#include "analysis/process/graph_physics.hpp"

#include <algorithm>
#include <cmath>

namespace aegis::analysis::process {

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
    if (!pinned) settled_ = false;
}

void GraphPhysics::step(double seconds)
{
    if (nodes_.empty() || !std::isfinite(seconds) || seconds <= 0.0) return;
    const double dt = std::clamp(seconds, 0.001, 0.05);
    std::vector<GraphPoint> forces(nodes_.size());

    for (std::size_t left = 0; left < nodes_.size(); ++left) {
        for (std::size_t right = left + 1; right < nodes_.size(); ++right) {
            double dx = nodes_[right].position.x - nodes_[left].position.x;
            double dy = nodes_[right].position.y - nodes_[left].position.y;
            double distance_squared = dx * dx + dy * dy;
            if (distance_squared < 1.0e-8) {
                const double angle = static_cast<double>((left + 1) * 37 + (right + 1) * 91) * 0.017453292519943295;
                dx = std::cos(angle);
                dy = std::sin(angle);
                distance_squared = 1.0;
            }
            const double distance = std::sqrt(distance_squared);
            const double magnitude = std::min(1800.0, 90000.0 / distance_squared);
            const GraphPoint force{dx / distance * magnitude, dy / distance * magnitude};
            forces[left].x -= force.x;
            forces[left].y -= force.y;
            forces[right].x += force.x;
            forces[right].y += force.y;
        }
    }

    for (const auto& edge : edges_) {
        if (edge.parent >= nodes_.size() || edge.child >= nodes_.size()) continue;
        const auto& parent = nodes_[edge.parent].position;
        const auto& child = nodes_[edge.child].position;
        const double dx = child.x - parent.x;
        const double dy = child.y - parent.y;
        const double distance = std::max(0.001, std::hypot(dx, dy));
        const double magnitude = (distance - 260.0) * 2.2;
        const GraphPoint force{dx / distance * magnitude, dy / distance * magnitude};
        forces[edge.parent].x += force.x;
        forces[edge.parent].y += force.y;
        forces[edge.child].x -= force.x;
        forces[edge.child].y -= force.y;
    }

    const double damping = std::exp(-4.5 * dt);
    double max_speed = 0.0;
    for (std::size_t i = 0; i < nodes_.size(); ++i) {
        auto& node = nodes_[i];
        if (node.pinned) {
            node.velocity = {};
            continue;
        }
        forces[i].x -= node.position.x * 0.003;
        forces[i].y -= node.position.y * 0.003;
        node.velocity.x = (node.velocity.x + forces[i].x * dt) * damping;
        node.velocity.y = (node.velocity.y + forces[i].y * dt) * damping;
        const double speed = std::hypot(node.velocity.x, node.velocity.y);
        if (!std::isfinite(speed)) {
            node.velocity = {};
            continue;
        }
        if (speed > 1400.0) {
            node.velocity.x *= 1400.0 / speed;
            node.velocity.y *= 1400.0 / speed;
        }
        node.position.x += node.velocity.x * dt;
        node.position.y += node.velocity.y * dt;
        if (!std::isfinite(node.position.x) || !std::isfinite(node.position.y)) {
            node.position = {};
            node.velocity = {};
        }
        max_speed = std::max(max_speed, std::hypot(node.velocity.x, node.velocity.y));
    }
    settled_ = max_speed < 2.0;
}

bool GraphPhysics::settled() const { return settled_; }
const std::vector<GraphPhysicsNode>& GraphPhysics::nodes() const { return nodes_; }

} // namespace aegis::analysis::process
