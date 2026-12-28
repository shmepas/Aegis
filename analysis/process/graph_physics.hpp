#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace aegis::analysis::process {

struct GraphPoint {
    double x{};
    double y{};
};

struct GraphPhysicsNode {
    std::string id;
    GraphPoint position;
    GraphPoint velocity;
    bool pinned{};
};

struct GraphPhysicsEdge {
    std::size_t parent{};
    std::size_t child{};
};

class GraphPhysics final {
public:
    void reset(std::vector<GraphPhysicsNode> nodes, std::vector<GraphPhysicsEdge> edges);
    void set_position(std::size_t index, GraphPoint position);
    void set_pinned(std::size_t index, bool pinned);
    void step(double seconds);
    bool settled() const;
    const std::vector<GraphPhysicsNode>& nodes() const;

private:
    std::vector<GraphPhysicsNode> nodes_;
    std::vector<GraphPhysicsEdge> edges_;
    bool settled_{};
};

} // namespace aegis::analysis::process
