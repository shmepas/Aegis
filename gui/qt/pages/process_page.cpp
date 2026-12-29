#include "gui/qt/pages/page_builders.hpp"
#include "analysis/process/graph_physics.hpp"
#include "monitoring/windows/process/process_termination.hpp"

#include <QApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QCheckBox>
#include <QComboBox>
#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QGraphicsSceneMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QRadialGradient>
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
#include <cmath>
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

enum class NodeIcon { computer, network, parent, app };

class ProcessNode final : public QGraphicsItem {
public:
    ProcessNode(const QString& title, QColor color, NodeIcon icon, qreal radius, int hidden, int row,
                std::function<void(int, bool)> clicked, std::function<void(int, bool)> dragging,
                std::function<void(int, QPointF)> moved)
        : title_(title), color_(color), icon_(icon), radius_(radius), hidden_(hidden), row_(row),
          clicked_(std::move(clicked)), dragging_(std::move(dragging)), moved_(std::move(moved))
    {
        if (row_ >= 0) setFlags(ItemIsSelectable | ItemIsMovable | ItemSendsGeometryChanges);
        setZValue(row_ < 0 ? 2 : 1);
    }

    QRectF boundingRect() const override
    {
        const qreal glow = radius_ + 16;
        const qreal half = std::max<qreal>(glow, 66);
        return QRectF(-half, -glow, half * 2, glow + radius_ + 28);
    }

    QPainterPath shape() const override
    {
        QPainterPath path;
        path.addEllipse(QPointF(), radius_, radius_);
        return path;
    }

    void paint(QPainter* painter, const QStyleOptionGraphicsItem*, QWidget*) override
    {
        QRadialGradient glow(QPointF(), radius_ + 16);
        QColor light = color_;
        light.setAlpha(isSelected() ? 170 : 90);
        glow.setColorAt((radius_ - 4) / (radius_ + 16), light);
        light.setAlpha(0);
        glow.setColorAt(1.0, light);
        painter->setPen(Qt::NoPen);
        painter->setBrush(glow);
        painter->drawEllipse(QPointF(), radius_ + 16, radius_ + 16);

        painter->setBrush(color_.darker(520));
        painter->setPen(QPen(color_, isSelected() ? 3.5 : 2.0));
        painter->drawEllipse(QPointF(), radius_, radius_);
        drawIcon(painter);

        QFont font = painter->font();
        font.setPixelSize(row_ < 0 ? 16 : 14);
        font.setBold(row_ < 0);
        painter->setFont(font);
        painter->setPen(QColor("#e5f0f3"));
        painter->drawText(QRectF(-64, radius_ + 5, 128, 20), Qt::AlignHCenter | Qt::AlignTop,
                          QFontMetrics(font).elidedText(title_, Qt::ElideRight, 126));

        if (hidden_ > 0) {
            const QRectF badge(radius_ * 0.45, -radius_ - 6, 32, 17);
            painter->setPen(QPen(color_, 1));
            painter->setBrush(QColor("#10191f"));
            painter->drawRoundedRect(badge, 8, 8);
            font.setPixelSize(10);
            painter->setFont(font);
            painter->setPen(color_.lighter(140));
            painter->drawText(badge, Qt::AlignCenter, QStringLiteral("+%1").arg(hidden_));
        }
    }

protected:
    void mousePressEvent(QGraphicsSceneMouseEvent* event) override
    {
        QGraphicsItem::mousePressEvent(event);
        if (row_ < 0) return;
        dragging_(row_, true);
        clicked_(row_, false);
    }
    void mouseReleaseEvent(QGraphicsSceneMouseEvent* event) override
    {
        QGraphicsItem::mouseReleaseEvent(event);
        if (row_ >= 0) dragging_(row_, false);
    }
    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent* event) override
    {
        event->accept();
        if (row_ >= 0) clicked_(row_, true);
    }
    QVariant itemChange(GraphicsItemChange change, const QVariant& value) override
    {
        if (change == ItemPositionHasChanged && row_ >= 0) moved_(row_, value.toPointF());
        return QGraphicsItem::itemChange(change, value);
    }

private:
    void drawIcon(QPainter* painter) const
    {
        const qreal s = radius_ * 0.5;
        painter->setPen(QPen(color_.lighter(135), 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        painter->setBrush(Qt::NoBrush);
        switch (icon_) {
        case NodeIcon::network:
            painter->drawEllipse(QPointF(), s, s);
            painter->drawEllipse(QPointF(), s * 0.45, s);
            painter->drawLine(QPointF(-s, 0), QPointF(s, 0));
            break;
        case NodeIcon::parent:
            for (const qreal top : {-s, s * 0.15}) {
                painter->drawRoundedRect(QRectF(-s, top, s * 2, s * 0.85), 2, 2);
                painter->drawPoint(QPointF(-s * 0.55, top + s * 0.42));
            }
            break;
        case NodeIcon::app:
            painter->drawRoundedRect(QRectF(-s, -s * 0.8, s * 2, s * 1.6), 3, 3);
            painter->drawLine(QPointF(-s, -s * 0.3), QPointF(s, -s * 0.3));
            break;
        case NodeIcon::computer:
            painter->drawRoundedRect(QRectF(-s, -s * 0.85, s * 2, s * 1.35), 3, 3);
            painter->drawLine(QPointF(0, s * 0.5), QPointF(0, s * 0.85));
            painter->drawLine(QPointF(-s * 0.55, s * 0.85), QPointF(s * 0.55, s * 0.85));
            break;
        }
    }

    QString title_;
    QColor color_;
    NodeIcon icon_;
    qreal radius_{};
    int hidden_{};
    int row_{};
    std::function<void(int, bool)> clicked_;
    std::function<void(int, bool)> dragging_;
    std::function<void(int, QPointF)> moved_;
};

QPainterPath curved_edge(QPointF from, QPointF to)
{
    const QPointF delta = to - from;
    const QPointF control = (from + to) / 2.0 + QPointF(-delta.y(), delta.x()) * 0.08;
    QPainterPath path(from);
    path.quadTo(control, to);
    return path;
}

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
        setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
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
    auto* intro = new QLabel("Связи показывают родителя процесса. Бирюзовый: есть сеть, фиолетовый: есть дочерние, синий: остальные. Жёлтый: подозрительно, красный: угроза (по данным сканера). Пунктир: родитель определён только по PID. ×N: группа одинаковых. Двойной клик раскрывает.", page);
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
    auto* danger_only = new QCheckBox("Только подозрительные", page);
    controls->addWidget(danger_only);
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
    struct EdgeVisual { int parent{}; int child{}; QGraphicsPathItem* item{}; };
    auto edge_items = std::make_shared<QVector<EdgeVisual>>();
    auto physics_paused = std::make_shared<bool>(false);
    auto saved_positions = std::make_shared<QHash<QString, QPointF>>();
    auto updating_scene = std::make_shared<bool>(false);
    auto timer = new QTimer(page);
    timer->setInterval(16);
    page->timer = timer;
    auto frame_clock = std::make_shared<QElapsedTimer>();
    auto selected_key = std::make_shared<QString>();
    auto need_fit = std::make_shared<bool>(true);
    auto first_expand = std::make_shared<bool>(true);
    // Большое постоянное поле: вид не прыгает, пока узлы движутся.
    scene->setSceneRect(-4000, -4000, 8000, 8000);

    *redraw = [=] {
        scene->clear();
        node_items->clear();
        physics_rows->clear();
        edge_items->clear();
        if (records->isEmpty()) return;
        std::unordered_map<std::uint32_t, int> by_pid;
        for (int i = 0; i < records->size(); ++i) by_pid[records->at(i).pid] = i;
        std::vector<int> parents(static_cast<std::size_t>(records->size()), -1);
        for (int row = 0; row < records->size(); ++row) {
            const auto& child = records->at(row);
            const auto found = by_pid.find(child.parent_pid);
            if (child.parent_pid == 0 || found == by_pid.end() || found->second == row) continue;
            const auto& candidate = records->at(found->second);
            // Отбрасываем только заведомо повторно выданный PID.
            if (child.creation_time != 0 && candidate.creation_time > child.creation_time) continue;
            parents[static_cast<std::size_t>(row)] = found->second;
        }
        for (int row = 0; row < records->size(); ++row) {
            std::unordered_set<int> seen{row};
            for (int cursor = parents[row]; cursor >= 0; cursor = parents[cursor]) {
                if (!seen.insert(cursor).second) { parents[row] = -1; break; }
            }
        }
        const auto parent_index = [&](int row) { return parents[static_cast<std::size_t>(row)]; };
        std::vector<std::vector<int>> children(static_cast<std::size_t>(records->size()));
        std::vector<int> roots;
        for (int i = 0; i < records->size(); ++i) {
            const int parent = parent_index(i);
            if (parent < 0) roots.push_back(i);
            else children[static_cast<std::size_t>(parent)].push_back(i);
        }

        if (*first_expand) {
            *first_expand = false;
            for (int i = 0; i < records->size(); ++i)
                if (!children[static_cast<std::size_t>(i)].empty()) expanded->insert(process_key(records->at(i)));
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

        const auto rank = [&](int row) {
            const QString& value = records->at(row).severity;
            return value == QStringLiteral("угроза") ? 2 : (value == QStringLiteral("подозрительно") ? 1 : 0);
        };
        QHash<int, int> group_size;
        QHash<int, QString> group_of;
        if (danger_only->isChecked()) {
            // Опасные процессы вместе со всей цепочкой родителей.
            std::unordered_set<int> wanted;
            visible.clear();
            for (int i = 0; i < records->size(); ++i) {
                if (rank(i) == 0) continue;
                for (int cursor = i; cursor >= 0 && wanted.insert(cursor).second; cursor = parent_index(cursor))
                    visible.push_back(cursor);
            }
        } else if (needle.isEmpty()) {
            // Три и более одинаковых процесса без потомков у одного родителя сворачиваем в один узел.
            QHash<QString, std::vector<int>> groups;
            for (const int row : visible) {
                if (!children[static_cast<std::size_t>(row)].empty()) continue;
                const int parent = parent_index(row);
                groups[(parent < 0 ? QStringLiteral("root") : process_key(records->at(parent)))
                       + u'/' + records->at(row).name.toCaseFolded()].push_back(row);
            }
            std::unordered_set<int> folded_rows;
            for (auto it = groups.cbegin(); it != groups.cend(); ++it) {
                const auto& members = it.value();
                if (members.size() < 3) continue;
                for (const int row : members) group_of.insert(row, it.key());
                if (expanded->contains(it.key())) continue;
                const int worst = *std::max_element(members.begin(), members.end(),
                    [&](int a, int b) { return rank(a) < rank(b); });
                group_size.insert(worst, static_cast<int>(members.size()));
                for (const int row : members) if (row != worst) folded_rows.insert(row);
            }
            std::erase_if(visible, [&](int row) { return folded_rows.contains(row); });
        }

        const int omitted = std::max(0, static_cast<int>(visible.size()) - 150);
        if (omitted > 0) visible.resize(150);
        QHash<int, int> row_to_physics;
        std::vector<aegis::analysis::process::GraphPhysicsNode> physics_nodes;
        std::vector<aegis::analysis::process::GraphPhysicsEdge> physics_edges;

        // Начальная раскладка лучами от центра, чтобы физике почти не пришлось двигать узлы.
        std::unordered_set<int> shown(visible.begin(), visible.end());
        std::unordered_map<int, std::vector<int>> tree;
        for (const int row : visible) {
            const int parent = parent_index(row);
            tree[shown.contains(parent) ? parent : -1].push_back(row);
        }
        std::function<int(int)> leaves = [&](int row) {
            int total = 0;
            for (const int child : tree[row]) total += leaves(child);
            return std::max(1, total);
        };
        std::unordered_map<int, QPointF> initial_positions;
        std::function<void(int, double, double, int)> place = [&](int row, double from, double to, int depth) {
            const double total = leaves(row);
            double start = from;
            int index = 0;
            for (const int child : tree[row]) {
                const double sweep = (to - from) * leaves(child) / total;
                const double angle = start + sweep / 2;
                const double base = std::max(200.0, static_cast<double>(tree[-1].size()) * 15.0);
                const double radius = base + (depth * 170.0) + (depth == 0 && index % 2 != 0 ? 90.0 : 0.0);
                initial_positions[child] = QPointF(std::cos(angle), std::sin(angle)) * radius;
                place(child, start, start + sweep, depth + 1);
                start += sweep;
                ++index;
            }
        };
        place(-1, 0.0, 6.283185307179586, 0);

        // Центр графа: этот компьютер. Он всегда закреплён.
        physics_nodes.push_back({"computer", {0.0, 0.0}, {}, true});
        physics_rows->push_back(-1);
        auto* hub = new ProcessNode(QStringLiteral("Этот компьютер"), QColor("#22d3ee"), NodeIcon::computer,
                                    46, 0, -1, {}, {}, {});
        node_items->insert(-1, hub);
        scene->addItem(hub);
        row_to_physics.insert(-1, 0);

        for (const int row : visible) {
            const auto& p = records->at(row);
            const QString stable_key = process_key(p);
            const QPointF pos = saved_positions->value(stable_key, initial_positions[row]);
            const int physics_index = static_cast<int>(physics_nodes.size());
            row_to_physics.insert(row, physics_index);
            physics_rows->push_back(row);
            physics_nodes.push_back({stable_key.toStdString(), {pos.x(), pos.y()}, {}, false});

            const bool has_children = !children[static_cast<std::size_t>(row)].empty();
            int hidden = 0;
            int highest = 0;
            if (has_children && !expanded->contains(stable_key)) {
                std::function<void(int)> count_hidden = [&](int descendant) {
                    ++hidden;
                    const QString& value = records->at(descendant).severity;
                    highest = std::max(highest, value == QStringLiteral("угроза") ? 2 :
                        (value == QStringLiteral("подозрительно") ? 1 : 0));
                    for (int child : children[static_cast<std::size_t>(descendant)]) count_hidden(child);
                };
                for (int child : children[static_cast<std::size_t>(row)]) count_hidden(child);
            }

            const NodeIcon icon = !p.connections.isEmpty() ? NodeIcon::network
                : (has_children ? NodeIcon::parent : NodeIcon::app);
            QColor color(icon == NodeIcon::network ? "#2dd4cf" : (has_children ? "#a78bfa" : "#60a5fa"));
            // Опасная оценка самого процесса или скрытых потомков важнее цвета типа.
            if (p.severity == QStringLiteral("угроза") || highest == 2) color = QColor("#f05d6c");
            else if (p.severity == QStringLiteral("подозрительно") || highest == 1) color = QColor("#f5b942");
            QString title = p.name;
            if (group_size.contains(row)) title += QStringLiteral(" ×%1").arg(group_size.value(row));
            const bool risky = p.severity == QStringLiteral("угроза") || p.severity == QStringLiteral("подозрительно");
            if (risky) title = QStringLiteral("⚠ ") + title;
            const QString group_key = group_of.value(row);
            auto* node = new ProcessNode(title, color, icon, risky ? 40 : (has_children ? 32 : 25), hidden, row,
                [=](int clicked_row, bool double_click) {
                *selected = clicked_row;
                const auto& item = records->at(clicked_row);
                *selected_key = process_key(item);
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
                    const QString key = group_key.isEmpty() ? process_key(item) : group_key;
                    if (expanded->contains(key)) expanded->remove(key);
                    else expanded->insert(key);
                    // Отложенно: нельзя удалять узел из его же обработчика мыши.
                    QTimer::singleShot(0, page, [redraw] { (*redraw)(); });
                }
            }, [=](int dragged_row, bool active) {
                const int index = row_to_physics.value(dragged_row, -1);
                if (index >= 0) {
                    physics->set_pinned(static_cast<std::size_t>(index), active);
                    if (page->isVisible() && !*physics_paused && !timer->isActive()) {
                        frame_clock->restart();
                        timer->start();
                    }
                }
            }, [=](int moved_row, QPointF point) {
                if (*updating_scene) return;
                const int index = row_to_physics.value(moved_row, -1);
                if (index < 0) return;
                physics->set_position(static_cast<std::size_t>(index), {point.x(), point.y()});
                saved_positions->insert(process_key(records->at(moved_row)), point);
                for (const auto& edge : *edge_items) {
                    if (edge.parent != moved_row && edge.child != moved_row) continue;
                    edge.item->setPath(curved_edge(node_items->value(edge.parent)->pos(), node_items->value(edge.child)->pos()));
                }
                if (page->isVisible() && !*physics_paused && !timer->isActive()) {
                    frame_clock->restart();
                    timer->start();
                }
            });
            node->setToolTip(QStringLiteral("%1\nPID %2\n%3\nСетевых записей: %4")
                .arg(p.name).arg(p.pid).arg(p.severity).arg(p.connections.size()));
            node->setPos(pos);
            node->setSelected(stable_key == *selected_key);
            node_items->insert(row, node);
            scene->addItem(node);
        }
        for (const int row : visible) {
            int parent = parent_index(row);
            if (!shown.contains(parent)) parent = -1;
            const QString& severity = records->at(row).severity;
            const bool unverified = parent >= 0 && (records->at(row).creation_time == 0 || records->at(parent).creation_time == 0);
            const bool danger = severity == QStringLiteral("угроза") || severity == QStringLiteral("подозрительно");
            QColor color(parent < 0 ? "#2b7f8c" : "#7563b5");
            if (danger) color = severity_color(severity);
            QPen pen(color, danger ? 3.0 : 1.8, unverified ? Qt::DashLine : Qt::SolidLine);
            auto* edge = scene->addPath(curved_edge(node_items->value(parent)->pos(), node_items->value(row)->pos()), pen);
            edge->setZValue(-1);
            edge_items->push_back({parent, row, edge});
            physics_edges.push_back({static_cast<std::size_t>(row_to_physics.value(parent)),
                                     static_cast<std::size_t>(row_to_physics.value(row))});
        }
        if (omitted > 0) {
            auto* omitted_text = scene->addSimpleText(QStringLiteral("Скрыто процессов: %1 (лимит — 150)").arg(omitted));
            omitted_text->setBrush(QColor("#aec2c8"));
            omitted_text->setPos(-90, -90);
        }
        physics->reset(std::move(physics_nodes), std::move(physics_edges));
        frame_clock->restart();
        if (page->isVisible() && !*physics_paused) timer->start();
        if (*need_fit && page->isVisible()) {
            *need_fit = false;
            QTimer::singleShot(0, graph, [graph, scene] {
                graph->fitInView(scene->itemsBoundingRect().adjusted(-40, -40, 40, 40), Qt::KeepAspectRatio);
                if (graph->transform().m11() < 0.7) {
                    graph->resetTransform();
                    graph->scale(0.7, 0.7);
                    graph->centerOn(scene->itemsBoundingRect().center());
                }
            });
        }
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
                if (row >= 0) saved_positions->insert(process_key(records->at(row)), QPointF(point.x, point.y));
            }
        }
        for (const auto& edge : *edge_items) {
            ProcessNode* parent_node = node_items->value(edge.parent, nullptr);
            ProcessNode* child_node = node_items->value(edge.child, nullptr);
            if (parent_node && child_node)
                edge.item->setPath(curved_edge(parent_node->pos(), child_node->pos()));
        }
        *updating_scene = false;
        if (physics->settled()) timer->stop();
    });

    widgets.display_snapshot = [records, status, redraw, selected, selected_key, details, terminate_one, terminate_branch](aegis::monitoring::windows::ProcessSnapshot snapshot) {
        *records = std::move(snapshot.processes);
        // Номера строк меняются между снимками: ищем выбранный процесс заново по PID и времени.
        *selected = -1;
        for (int i = 0; i < records->size(); ++i)
            if (process_key(records->at(i)) == *selected_key) *selected = i;
        terminate_one->setEnabled(*selected >= 0);
        terminate_branch->setEnabled(*selected >= 0);
        if (*selected < 0) details->setText(QStringLiteral("Выберите процесс на графе."));
        status->setText(snapshot.error.isEmpty()
            ? QStringLiteral("Процессов в снимке: %1. Обновление не включает историю изменений файлов или реестра.").arg(records->size())
            : snapshot.error);
        (*redraw)();
    };
    QObject::connect(search, &QLineEdit::textChanged, page, [redraw] { (*redraw)(); });
    QObject::connect(mode, &QComboBox::currentIndexChanged, page, [redraw] { (*redraw)(); });
    QObject::connect(danger_only, &QCheckBox::toggled, page, [redraw, need_fit] { *need_fit = true; (*redraw)(); });
    QObject::connect(fit, &QPushButton::clicked, graph, [graph, scene] { graph->fitInView(scene->itemsBoundingRect().adjusted(-40, -40, 40, 40), Qt::KeepAspectRatio); });
    QObject::connect(pause, &QPushButton::clicked, page, [=] {
        *physics_paused = !*physics_paused;
        pause->setText(*physics_paused ? "Продолжить физику" : "Пауза физики");
        if (*physics_paused) timer->stop();
        else if (page->isVisible() && !physics->settled()) timer->start();
    });
    QObject::connect(widgets.refresh, &QPushButton::clicked, page, refresh_processes);
    const auto terminate_action = [=](bool include_children) {
        if (*selected < 0 || *selected >= records->size()) return;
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
        // Копии: пока открыт диалог, может прийти обновление и номера строк изменятся.
        std::vector<ProcessRecord> confirmed;
        for (int row : targets) confirmed.push_back(records->at(row));
        QStringList list;
        for (const auto& process : confirmed) {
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
        for (const auto& process : confirmed) {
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
