#include "analysis/process/graph_physics.hpp"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << message << '\n';
        std::exit(1);
    }
}

} // namespace

int main()
{
    using namespace aegis::analysis::process;
    GraphPhysics physics;
    physics.reset({{"a", {}, {}, false}, {"b", {}, {}, false}}, {});
    for (int i = 0; i < 240; ++i) physics.step(1.0 / 60.0);
    const auto& separated = physics.nodes();
    require(std::hypot(separated[0].position.x - separated[1].position.x,
                       separated[0].position.y - separated[1].position.y) > 1.0,
            "совпавшие узлы не разошлись");
    for (const auto& node : separated)
        require(std::isfinite(node.position.x) && std::isfinite(node.position.y) &&
                std::isfinite(node.velocity.x) && std::isfinite(node.velocity.y), "физика выдала NaN/Inf");

    physics.reset({{"root", {-300, 0}, {}, false}, {"child", {300, 0}, {}, false}}, {{0, 1}});
    for (int i = 0; i < 2400 && !physics.settled(); ++i) physics.step(1.0 / 60.0);
    require(physics.settled(), "связанный граф не успокоился");
    return 0;
}
