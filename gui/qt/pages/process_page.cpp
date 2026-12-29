#include "gui/qt/pages/page_builders.hpp"
#include "analysis/process/graph_physics.hpp"
#include "monitoring/windows/process/process_termination.hpp"

#include <QApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QComboBox>
#include <QGraphicsRectItem>
#include <QGraphicsLineItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QGraphicsView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QElapsedTimer>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
#include <QStandardPaths>
#include <QTextStream>
#include <QTimer>
#include <QSet>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>
#include <functional>
#include <unordered_map>
#include <unordered_set>

namespace aegis::gui::pages {
namespace {

using ProcessRecord = aegis::monitoring::windows::ProcessRecord;

QString process_key(const ProcessRecord& process)
{
    return QStringLiteral("%1:%2").arg(process.pid).arg(process.creation_time);
}

QColor severity_color(const QString& severity)
{
    if (severity == QStringLiteral("угроза")) return QColor("#e45d68");
    if (severity == QStringLiteral("подозрительно")) return QColor("#e2a35b");
    if (severity == QStringLiteral("нет находок")) return QColor("#68c5b7");
    return QColor("#73858d");
}

class ProcessNode final : public QGraphicsRectItem {
public:
    ProcessNode(const ProcessRecord* process, int row, std::function<void(int, bool)> clicked,
                std::function<void(int, bool)> dragging, std::function<void(int, QPointF)> moved)
        : QGraphicsRectItem(0, 0, 210, 58), process_(process), row_(row), clicked_(std::move(clicked)),
          dragging_(std::move(dragging)), moved_(std::move(moved))
    {
        setBrush(severity_color(process->severity).darker(340));
        setPen(QPen(severity_color(process->severity), 2));
        setFlag(QGraphicsItem::ItemIsSelectable);
        setFlag(QGraphicsItem::ItemIsMovable);
        setFlag(QGraphicsItem::ItemSendsGeometryChanges);
        setToolTip(QStringLiteral("%1\nPID %2\n%3")
            .arg(process->name).arg(process->pid)
            .arg(process->severity));
        auto* name = new QGraphicsSimpleTextItem(process->name.left(26), this);
        name->setBrush(QColor("#e5f0f3"));
        name->setPos(9, 7);
        auto* status = new QGraphicsSimpleTextItem(QStringLiteral("PID %1 · %2 · сеть %3")
            .arg(process->pid).arg(process->severity).arg(process->connections.size()), this);
        status->setBrush(severity_color(process->severity));
        status->setPos(9, 31);
    }

protected:
    void mousePressEvent(QGraphicsSceneMouseEvent* event) override
    {
        dragging_(row_, true);
        clicked_(row_, false);
        QGraphicsRectItem::mousePressEvent(event);
    }
    void mouseReleaseEvent(QGraphicsSceneMouseEvent* event) override
    {
        QGraphicsRectItem::mouseReleaseEvent(event);
        dragging_(row_, false);
    }
    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent* event) override
    {
        clicked_(row_, true);
        QGraphicsRectItem::mouseDoubleClickEvent(event);
    }
    QVariant itemChange(GraphicsItemChange change, const QVariant& value) override
    {
        if (change == QGraphicsItem::ItemPositionHasChanged) moved_(row_, value.toPointF());
        return QGraphicsRectItem::itemChange(change, value);
    }

private:
    const ProcessRecord* process_{};
    int row_{};
    std::function<void(int, bool)> clicked_;
    std::function<void(int, bool)> dragging_;
    std::function<void(int, QPointF)> moved_;
};

class ProcessPageWidget final : public QWidget {
public:
    using QWidget::QWidget;
    QTimer* timer{};
protected:
    void showEvent(QShowEvent* event) override
    {
        QWidget::showEvent(event);
        if (timer != nullptr) timer->start();
    }
    void hideEvent(QHideEvent* event) override
    {
        if (timer != nullptr) timer->stop();
        QWidget::hideEvent(event);
    }
};

class ProcessGraphView final : public QGraphicsView {
public:
    explicit ProcessGraphView(QWidget* parent = nullptr) : QGraphicsView(parent)
    {
        setRenderHint(QPainter::Antialiasing);
        setDragMode(QGraphicsView::ScrollHandDrag);
        setViewportUpdateMode(QGraphicsView::BoundingRectViewportUpdate);
        setMinimumHeight(330);
    }

protected:
    void wheelEvent(QWheelEvent* event) override
    {
        const qreal factor = event->angleDelta().y() > 0 ? 1.12 : 1.0 / 1.12;
        scale(factor, factor);
        event->accept();
    }
};

} // namespace

QWidget* create_process_page(QWidget* parent, ProcessWidgets& widgets,
                             std::function<void()> refresh_processes)
{
    auto* page = new ProcessPageWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* intro = new QLabel("Связи показывают родителя процесса. Цвет и подпись оценки берутся из сканера; «нет данных» означает, что файл не удалось проверить.", page);
    intro->setWordWrap(true);
    intro->setObjectName("muted");
    layout->addWidget(intro);

    auto* controls = new QHBoxLayout;
    auto* search = new QLineEdit(page);
    search->setPlaceholderText("Найти процесс по имени, PID или пути");
    auto* mode = new QComboBox(page);
    mode->addItems({"Всё дерево процессов", "Ветка выбранного процесса"});
    widgets.refresh = new QPushButton("Обновить", page);
    auto* fit = new QPushButton("Показать всё на экране", page);
    auto* pause = new QPushButton("Пауза физики", page);
    controls->addWidget(search, 1);
    controls->addWidget(mode);
    controls->addWidget(fit);
    controls->addWidget(pause);
    controls->addWidget(widgets.refresh);
    layout->addLayout(controls);

    auto* split = new QSplitter(Qt::Horizontal, page);
    auto* scene = new QGraphicsScene(split);
    auto* graph = new ProcessGraphView(split);
    graph->setScene(scene);
    graph->setBackgroundBrush(QColor("#10191f"));
    auto* details_panel = new QWidget(split);
    auto* details_layout = new QVBoxLayout(details_panel);
    auto* details = new QLabel("Выберите процесс на графе. Сетевые подключения доступны, если Windows разрешила прочитать таблицу IPv4.", details_panel);
    details->setWordWrap(true);
    details->setTextInteractionFlags(Qt::TextSelectableByMouse);
    details->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    details->setObjectName("muted");
    auto* terminate_one = new QPushButton("Завершить процесс…", details_panel);
    auto* terminate_branch = new QPushButton("Завершить вместе с дочерними…", details_panel);
    terminate_one->setEnabled(false);
    terminate_branch->setEnabled(false);
    details_layout->addWidget(details, 1);
    details_layout->addWidget(terminate_one);
    details_layout->addWidget(terminate_branch);
    details_panel->setMinimumWidth(280);
    details_panel->setMaximumWidth(360);
    split->addWidget(graph);
    split->addWidget(details_panel);
    split->setStretchFactor(0, 1);
    layout->addWidget(split, 1);

    auto* status = new QLabel("Снимок ещё не получен.", page);
    status->setObjectName("muted");
    layout->addWidget(status);

    auto records = std::make_shared<QVector<ProcessRecord>>();
    auto selected = std::make_shared<int>(-1);
    auto expanded = std::make_shared<QSet<QString>>();
    auto redraw = std::make_shared<std::function<void()>>();
    auto physics = std::make_shared<aegis::analysis::process::GraphPhysics>();
    auto node_items = std::make_shared<QHash<int, ProcessNode*>>();
    auto physics_rows = std::make_shared<QVector<int>>();
    struct EdgeVisual { int parent{}; int child{}; QGraphicsLineItem* item{}; };
    auto edge_items = std::make_shared<QVector<EdgeVisual>>();
    auto physics_paused = std::make_shared<bool>(false);
    auto saved_positions = std::make_shared<QHash<QString, QPointF>>();
    auto updating_scene = std::make_shared<bool>(false);
    auto timer = new QTimer(page);
    timer->setInterval(16);
    page->timer = timer;
    auto frame_clock = std::make_shared<QElapsedTimer>();

    *redraw = [=] {
        scene->clear();
        node_items->clear();
        physics_rows->clear();
        edge_items->clear();
        if (records->isEmpty()) return;
        std::unordered_map<std::uint32_t, int> by_pid;
        for (int i = 0; i < records->size(); ++i) by_pid[records->at(i).pid] = i;
        const auto parent_index = [&](int row) {
            const auto parent = by_pid.find(records->at(row).parent_pid);
            if (parent == by_pid.end() || parent->second == row) return -1;
            const auto& child_process = records->at(row);
            const auto& parent_process = records->at(parent->second);
            if (child_process.creation_time == 0 || parent_process.creation_time == 0 ||
                parent_process.creation_time > child_process.creation_time) return -1;
            return parent->second;
        };
        std::vector<std::vector<int>> children(static_cast<std::size_t>(records->size()));
        std::vector<int> roots;
        for (int i = 0; i < records->size(); ++i) {
            const int parent = parent_index(i);
            if (parent < 0) roots.push_back(i);
            else children[static_cast<std::size_t>(parent)].push_back(i);
        }

        std::vector<int> visible;
        const QString needle = search->text().trimmed().toCaseFolded();
        int branch_root = -1;
        if (mode->currentIndex() == 1 && *selected >= 0 && *selected < records->size()) branch_root = *selected;
        if (branch_root >= 0) {
            int current = branch_root;
            std::unordered_set<int> ancestors;
            while (true) {
                const int parent = parent_index(current);
                if (parent < 0 || ancestors.contains(parent)) break;
                ancestors.insert(parent);
                visible.push_back(parent);
                current = parent;
            }
            std::reverse(visible.begin(), visible.end());
            visible.push_back(branch_root);
            std::function<void(int)> add_descendants = [&](int row) {
                if (!expanded->contains(process_key(records->at(row)))) return;
                for (const int child : children[static_cast<std::size_t>(row)]) {
                    visible.push_back(child);
                    add_descendants(child);
                }
            };
            add_descendants(branch_root);
        } else {
            std::function<void(int)> add_expanded = [&](int row) {
                visible.push_back(row);
                if (!expanded->contains(process_key(records->at(row)))) return;
                for (const int child : children[static_cast<std::size_t>(row)]) add_expanded(child);
            };
            for (int root : roots) add_expanded(root);
        }
        if (!needle.isEmpty()) {
            std::vector<int> matches;
            for (int row : visible) {
                const auto& p = records->at(row);
                if (p.name.toCaseFolded().contains(needle) || QString::number(p.pid).contains(needle) ||
                    p.path.toCaseFolded().contains(needle)) matches.push_back(row);
            }
            visible = std::move(matches);
        }

        const int omitted = std::max(0, static_cast<int>(visible.size()) - 150);
        if (omitted > 0) visible.resize(150);
        std::unordered_map<int, QPointF> positions;
        std::vector<aegis::analysis::process::GraphPhysicsNode> physics_nodes;
        std::vector<aegis::analysis::process::GraphPhysicsEdge> physics_edges;
        QHash<int, int> row_to_physics;
        for (std::size_t i = 0; i < visible.size(); ++i) {
            const int row = visible[i];
            const auto& p = records->at(row);
            const int depth = [&] {
                int d = 0, cursor = row;
                QSet<int> seen;
                while (!seen.contains(cursor)) {
                    seen.insert(cursor);
                    const int parent = parent_index(cursor);
                    if (parent < 0) break;
                    ++d;
                    cursor = parent;
                    if (d > 30) break;
                }
                return d;
            }();
            const QString stable_key = process_key(p);
            const QPointF initial = saved_positions->value(stable_key, QPointF(depth * 245.0, static_cast<double>(i) * 78.0));
            const QPointF pos = initial;
            positions[row] = pos;
            const int physics_index = static_cast<int>(physics_nodes.size());
            row_to_physics.insert(row, physics_index);
            physics_rows->push_back(row);
            physics_nodes.push_back({stable_key.toStdString(), {pos.x(), pos.y()}, {}, false});
            auto* node = new ProcessNode(&p, row, [=](int clicked_row, bool double_click) {
                *selected = clicked_row;
                const auto& item = records->at(clicked_row);
                QString text = QStringLiteral("%1\nPID: %2\nПуть: %3\nSHA-256: %4\nОценка: %5")
                    .arg(item.name).arg(item.pid)
                    .arg(item.path.isEmpty() ? (item.path_error.isEmpty() ? QStringLiteral("нет данных") : item.path_error) : item.path)
                    .arg(item.sha256.isEmpty() ? QStringLiteral("нет данных") : item.sha256)
                    .arg(item.severity);
                if (!item.reasons.isEmpty()) text += QStringLiteral("\nПричины: %1").arg(item.reasons.join("; "));
                if (!item.connections_error.isEmpty()) text += QStringLiteral("\nСетевые подключения: %1").arg(item.connections_error);
                else if (item.connections.isEmpty()) text += QStringLiteral("\nСетевые подключения: нет видимых IPv4 TCP/UDP записей");
                else text += QStringLiteral("\nСетевые подключения:\n%1").arg(item.connections.join("\n"));
                details->setText(text);
                terminate_one->setEnabled(true);
                terminate_branch->setEnabled(true);
                if (double_click) {
                    const QString key = process_key(item);
                    if (expanded->contains(key)) expanded->remove(key);
                    else expanded->insert(key);
                    (*redraw)();
                }
            }, [=](int dragged_row, bool active) {
                const int index = row_to_physics.value(dragged_row, -1);
                if (index >= 0) {
                    physics->set_pinned(static_cast<std::size_t>(index), active);
                    if (active && page->isVisible() && !*physics_paused) timer->start();
                }
            }, [=](int moved_row, QPointF point) {
                if (*updating_scene) return;
                const int index = row_to_physics.value(moved_row, -1);
                if (index >= 0) physics->set_position(static_cast<std::size_t>(index), {point.x(), point.y()});
            });
            node->setPos(pos);
            node_items->insert(row, node);
            scene->addItem(node);
            if (!expanded->contains(process_key(p)) && !children[static_cast<std::size_t>(row)].empty()) {
                int hidden = 0;
                int highest = 0;
                std::function<void(int)> count_hidden = [&](int descendant) {
                    ++hidden;
                    const QString& value = records->at(descendant).severity;
                    const int rank = value == QStringLiteral("угроза") ? 4 :
                        (value == QStringLiteral("подозрительно") ? 3 :
                         (value == QStringLiteral("нет находок") ? 2 : 1));
                    highest = std::max(highest, rank);
                    for (int child : children[static_cast<std::size_t>(descendant)]) count_hidden(child);
                };
                for (int child : children[static_cast<std::size_t>(row)]) count_hidden(child);
                const QString top = highest == 4 ? QStringLiteral("угроза") :
                    (highest == 3 ? QStringLiteral("подозрительно") :
                     (highest == 2 ? QStringLiteral("нет находок") : QStringLiteral("нет данных")));
                auto* summary = scene->addSimpleText(QStringLiteral("свернуто: %1 · максимум: %2").arg(hidden).arg(top));
                summary->setBrush(severity_color(top));
                summary->setPos(pos + QPointF(7, 61));
            }
        }
        for (const auto& pair : positions) {
            const int row = pair.first;
            const int parent = parent_index(row);
            if (parent < 0 || !positions.contains(parent)) continue;
            const QPointF from = positions[parent] + QPointF(210, 29);
            const QPointF to = pair.second + QPointF(0, 29);
            auto* edge = scene->addLine(QLineF(from, to), QPen(QColor("#43616a"), 1.5));
            edge->setZValue(-1);
            edge_items->push_back({parent, row, edge});
            physics_edges.push_back({static_cast<std::size_t>(row_to_physics.value(parent)),
                                     static_cast<std::size_t>(row_to_physics.value(row))});
        }
        if (omitted > 0) {
            auto* omitted_text = scene->addSimpleText(QStringLiteral("Скрыто процессов: %1 (лимит — 150)").arg(omitted));
            omitted_text->setBrush(QColor("#aec2c8"));
            omitted_text->setPos(0, static_cast<double>(visible.size()) * 78.0 + 10);
        }
        physics->reset(std::move(physics_nodes), std::move(physics_edges));
        frame_clock->restart();
        if (page->isVisible() && !*physics_paused) timer->start();
        scene->setSceneRect(scene->itemsBoundingRect().adjusted(-30, -30, 30, 30));
    };

    QObject::connect(timer, &QTimer::timeout, page, [=] {
        if (*physics_paused || !page->isVisible()) {
            timer->stop();
            return;
        }
        if (physics->settled()) {
            timer->stop();
            return;
        }
        const double seconds = std::max(0.001, static_cast<double>(frame_clock->restart()) / 1000.0);
        physics->step(seconds);
        *updating_scene = true;
        for (int i = 0; i < physics_rows->size(); ++i) {
            const int row = physics_rows->at(i);
            if (ProcessNode* node = node_items->value(row, nullptr)) {
                const auto& point = physics->nodes().at(static_cast<std::size_t>(i)).position;
                node->setPos(point.x, point.y);
                saved_positions->insert(process_key(records->at(row)), QPointF(point.x, point.y));
            }
        }
        for (const auto& edge : *edge_items) {
            ProcessNode* parent_node = node_items->value(edge.parent, nullptr);
            ProcessNode* child_node = node_items->value(edge.child, nullptr);
            if (parent_node && child_node)
                edge.item->setLine(QLineF(parent_node->pos() + QPointF(210, 29), child_node->pos() + QPointF(0, 29)));
        }
        *updating_scene = false;
        scene->setSceneRect(scene->itemsBoundingRect().adjusted(-30, -30, 30, 30));
        if (physics->settled()) timer->stop();
    });

    widgets.display_snapshot = [records, status, redraw](aegis::monitoring::windows::ProcessSnapshot snapshot) {
        *records = std::move(snapshot.processes);
        status->setText(snapshot.error.isEmpty()
            ? QStringLiteral("Процессов в снимке: %1. Обновление не включает историю изменений файлов или реестра.").arg(records->size())
            : snapshot.error);
        (*redraw)();
    };
    QObject::connect(search, &QLineEdit::textChanged, page, [redraw] { (*redraw)(); });
    QObject::connect(mode, &QComboBox::currentIndexChanged, page, [redraw] { (*redraw)(); });
    QObject::connect(fit, &QPushButton::clicked, graph, [graph, scene] { graph->fitInView(scene->sceneRect(), Qt::KeepAspectRatio); });
    QObject::connect(pause, &QPushButton::clicked, page, [=] {
        *physics_paused = !*physics_paused;
        pause->setText(*physics_paused ? "Продолжить физику" : "Пауза физики");
        if (*physics_paused) timer->stop();
        else if (page->isVisible() && !physics->settled()) timer->start();
    });
    QObject::connect(widgets.refresh, &QPushButton::clicked, page, refresh_processes);
    const auto terminate_action = [=](bool include_children) {
        if (*selected < 0 || *selected >= records->size()) return;
        const auto& chosen = records->at(*selected);
        std::vector<int> targets{*selected};
        if (include_children) {
            for (qsizetype cursor = 0; cursor < static_cast<qsizetype>(targets.size()); ++cursor) {
                const int parent_row = targets[static_cast<std::size_t>(cursor)];
                for (int i = 0; i < records->size(); ++i) {
                    const auto& child = records->at(i);
                    if (child.parent_pid != records->at(parent_row).pid || child.creation_time == 0 ||
                        records->at(parent_row).creation_time == 0 ||
                        child.creation_time < records->at(parent_row).creation_time ||
                        std::find(targets.begin(), targets.end(), i) != targets.end()) continue;
                    targets.push_back(i);
                }
            }
            std::sort(targets.begin(), targets.end(), [records](int left, int right) {
                return records->at(left).creation_time > records->at(right).creation_time;
            });
        }
        QStringList list;
        for (int row : targets) {
            const auto& process = records->at(row);
            list.push_back(QStringLiteral("%1 — PID %2\n%3")
                .arg(process.name).arg(process.pid)
                .arg(process.path.isEmpty() ? QStringLiteral("путь недоступен") : process.path));
        }
        const QString action = include_children ? QStringLiteral("завершить выбранный процесс и его дочерние")
                                                : QStringLiteral("завершить выбранный процесс");
        QMessageBox confirm(QMessageBox::Warning, QStringLiteral("Подтверждение завершения"),
            QStringLiteral("Будет выполнено действие: %1.\n\n%2\n\nПродолжить?")
                .arg(action, list.join(QStringLiteral("\n\n"))), QMessageBox::Yes | QMessageBox::No, page);
        confirm.setDefaultButton(QMessageBox::No);
        if (confirm.exec() != QMessageBox::Yes) return;

        QStringList failures;
        for (int row : targets) {
            const auto& process = records->at(row);
            const auto result = aegis::monitoring::windows::terminate_process(process.pid, process.creation_time);
            const QString log_dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
            bool logged = QDir().mkpath(log_dir);
            QFile log(QDir(log_dir).filePath(QStringLiteral("process-actions.log")));
            if (logged && log.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
                QTextStream output(&log);
                output << QDateTime::currentDateTime().toString(Qt::ISODateWithMs) << '\t'
                       << (include_children ? "ветка" : "процесс") << '\t' << process.pid << '\t'
                       << process.name << '\t' << process.path << '\t'
                       << (result.terminated ? QStringLiteral("завершён") : result.error) << '\n';
                logged = output.status() == QTextStream::Ok;
            } else logged = false;
            if (!logged) failures.push_back(QStringLiteral("PID %1 (%2): не удалось записать действие в журнал.")
                .arg(process.pid).arg(process.name));
            if (!result.terminated) failures.push_back(QStringLiteral("PID %1 (%2): %3")
                .arg(process.pid).arg(process.name, result.error));
        }
        if (failures.isEmpty()) QMessageBox::information(page, QStringLiteral("Завершение процесса"), QStringLiteral("Команда завершения отправлена. Результат записан в журнал действий."));
        else QMessageBox::warning(page, QStringLiteral("Не все процессы завершены"), failures.join('\n'));
        refresh_processes();
    };
    QObject::connect(terminate_one, &QPushButton::clicked, page, [terminate_action] { terminate_action(false); });
    QObject::connect(terminate_branch, &QPushButton::clicked, page, [terminate_action] { terminate_action(true); });
    return page;
}

} // namespace aegis::gui::pages
