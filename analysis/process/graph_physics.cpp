#include "analysis/process/graph_physics.hpp"

#include <algorithm>
#include <cmath>

namespace aegis::analysis::process {

namespace {
constexpr double repulsion = 4000.0;     // разводит все узлы
constexpr double min_distance = 100.0;   // ближе узлы считаются наложенными
constexpr double collision = 30.0;
constexpr double link_length = 190.0;
constexpr double link_stiffness = 6.0;
constexpr double gravity = 0.05;         // притяжение к центру
constexpr double max_step = 1.0 / 120.0;
} // namespace

void GraphPhysics::reset(std::vector<GraphPhysicsNode> nodes, std::vector<GraphPhysicsEdge> edges)
{
    nodes_ = std::move(nodes);
    edges_ = std::move(edges);
    settled_ = false;
}

void GraphPhysics::set_position(std::size_t index, GraphPoint position)
{
    if (index >= nodes_.size()) return;
    nodes_[index].position = position;
    nodes_[index].velocity = {};
    settled_ = false;
}

void GraphPhysics::set_pinned(std::size_t index, bool pinned)
{
    if (index >= nodes_.size()) return;
    if (nodes_[index].pinned != pinned) settled_ = false;
    nodes_[index].pinned = pinned;
}

void GraphPhysics::step(double seconds)
{
    if (nodes_.empty() || !std::isfinite(seconds) || seconds <= 0.0) return;
    const double total = std::clamp(seconds, 0.001, 0.05);
    const int substeps = static_cast<int>(std::ceil(total / max_step));
    const double dt = total / substeps;
    const double damping = std::exp(-6.0 * dt);

    std::vector<int> degree(nodes_.size(), 0);
    for (const auto& edge : edges_) {
        if (edge.parent >= nodes_.size() || edge.child >= nodes_.size()) continue;
        ++degree[edge.parent];
        ++degree[edge.child];
    }

    std::vector<GraphPoint> forces(nodes_.size());
    double max_speed = 0.0;
    double max_force = 0.0;
    for (int substep = 0; substep < substeps; ++substep) {
        std::fill(forces.begin(), forces.end(), GraphPoint{});
        for (std::size_t left = 0; left < nodes_.size(); ++left) {
            for (std::size_t right = left + 1; right < nodes_.size(); ++right) {
                double dx = nodes_[right].position.x - nodes_[left].position.x;
                double dy = nodes_[right].position.y - nodes_[left].position.y;
                double distance = std::hypot(dx, dy);
                if (distance < 1.0e-4) {
                    const double angle = static_cast<double>((left + 1) * 37 + (right + 1) * 91) * 0.017453292519943295;
                    dx = std::cos(angle);
                    dy = std::sin(angle);
                    distance = 1.0;
                }
                double magnitude = repulsion / std::max(distance, 20.0);
                if (distance < min_distance) magnitude += (min_distance - distance) * collision;
                const GraphPoint force{dx / distance * magnitude, dy / distance * magnitude};
                forces[left].x -= force.x;
                forces[left].y -= force.y;
                forces[right].x += force.x;
                forces[right].y += force.y;
            }
        }
        for (const auto& edge : edges_) {
            if (edge.parent >= nodes_.size() || edge.child >= nodes_.size()) continue;
            const double dx = nodes_[edge.child].position.x - nodes_[edge.parent].position.x;
            const double dy = nodes_[edge.child].position.y - nodes_[edge.parent].position.y;
            const double distance = std::max(0.001, std::hypot(dx, dy));
            // У узлов с множеством связей каждая связь слабее, чтобы их не трясло.
            const int busiest = std::max({1, degree[edge.parent], degree[edge.child]});
            const double magnitude = (distance - link_length) * link_stiffness / std::sqrt(static_cast<double>(busiest));
            const GraphPoint force{dx / distance * magnitude, dy / distance * magnitude};
            forces[edge.parent].x += force.x;
            forces[edge.parent].y += force.y;
            forces[edge.child].x -= force.x;
            forces[edge.child].y -= force.y;
        }
        max_speed = 0.0;
        max_force = 0.0;
        for (std::size_t i = 0; i < nodes_.size(); ++i) {
            auto& node = nodes_[i];
            if (node.pinned) {
                node.velocity = {};
                continue;
            }
            forces[i].x -= node.position.x * gravity;
            forces[i].y -= node.position.y * gravity;
            node.velocity.x = (node.velocity.x + forces[i].x * dt) * damping;
            node.velocity.y = (node.velocity.y + forces[i].y * dt) * damping;
            double speed = std::hypot(node.velocity.x, node.velocity.y);
            if (!std::isfinite(speed)) {
                node.velocity = {};
                continue;
            }
            if (speed > 900.0) {
                node.velocity.x *= 900.0 / speed;
                node.velocity.y *= 900.0 / speed;
                speed = 900.0;
            }
            node.position.x += node.velocity.x * dt;
            node.position.y += node.velocity.y * dt;
            max_speed = std::max(max_speed, speed);
            max_force = std::max(max_force, std::hypot(forces[i].x, forces[i].y));
        }
    }
    settled_ = max_speed < 4.0 && max_force < 10.0;
}

bool GraphPhysics::settled() const { return settled_; }
const std::vector<GraphPhysicsNode>& GraphPhysics::nodes() const { return nodes_; }

} // namespace aegis::analysis::process
