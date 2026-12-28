#include "gui/qt/pages/page_builders.hpp"

#include <QApplication>
#include <QComboBox>
#include <QGraphicsRectItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QGraphicsView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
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
    ProcessNode(const ProcessRecord* process, int row, std::function<void(int, bool)> clicked)
        : QGraphicsRectItem(0, 0, 210, 58), process_(process), row_(row), clicked_(std::move(clicked))
    {
        setBrush(severity_color(process->severity).darker(340));
        setPen(QPen(severity_color(process->severity), 2));
        setFlag(QGraphicsItem::ItemIsSelectable);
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
        clicked_(row_, false);
        QGraphicsRectItem::mousePressEvent(event);
    }
    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent* event) override
    {
        clicked_(row_, true);
        QGraphicsRectItem::mouseDoubleClickEvent(event);
    }

private:
    const ProcessRecord* process_{};
    int row_{};
    std::function<void(int, bool)> clicked_;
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
    auto* page = new QWidget(parent);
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
    controls->addWidget(search, 1);
    controls->addWidget(mode);
    controls->addWidget(fit);
    controls->addWidget(widgets.refresh);
    layout->addLayout(controls);

    auto* split = new QSplitter(Qt::Horizontal, page);
    auto* scene = new QGraphicsScene(split);
    auto* graph = new ProcessGraphView(split);
    graph->setScene(scene);
    graph->setBackgroundBrush(QColor("#10191f"));
    auto* details = new QLabel("Выберите процесс на графе. Сетевые подключения доступны, если Windows разрешила прочитать таблицу IPv4.", split);
    details->setWordWrap(true);
    details->setTextInteractionFlags(Qt::TextSelectableByMouse);
    details->setMinimumWidth(280);
    details->setMaximumWidth(360);
    details->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    details->setObjectName("card");
    split->addWidget(graph);
    split->addWidget(details);
    split->setStretchFactor(0, 1);
    layout->addWidget(split, 1);

    auto* status = new QLabel("Снимок ещё не получен.", page);
    status->setObjectName("muted");
    layout->addWidget(status);

    auto records = std::make_shared<QVector<ProcessRecord>>();
    auto selected = std::make_shared<int>(-1);
    auto expanded = std::make_shared<QSet<QString>>();
    auto redraw = std::make_shared<std::function<void()>>();

    *redraw = [=] {
        scene->clear();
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
            const QPointF pos(depth * 245.0, static_cast<double>(i) * 78.0);
            positions[row] = pos;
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
                if (double_click) {
                    const QString key = process_key(item);
                    if (expanded->contains(key)) expanded->remove(key);
                    else expanded->insert(key);
                    (*redraw)();
                }
            });
            node->setPos(pos);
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
        }
        if (omitted > 0) {
            auto* omitted_text = scene->addSimpleText(QStringLiteral("Скрыто процессов: %1 (лимит — 150)").arg(omitted));
            omitted_text->setBrush(QColor("#aec2c8"));
            omitted_text->setPos(0, static_cast<double>(visible.size()) * 78.0 + 10);
        }
        scene->setSceneRect(scene->itemsBoundingRect().adjusted(-30, -30, 30, 30));
    };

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
    QObject::connect(widgets.refresh, &QPushButton::clicked, page, refresh_processes);
    return page;
}

} // namespace aegis::gui::pages
