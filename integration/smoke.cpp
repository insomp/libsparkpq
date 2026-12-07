#include <sparkpq/protocol.hpp>
int main() {
    sparkpq::Id params{}, chain{};
    params[0] = 1; chain[0] = 2;
    const sparkpq::Engine engine({params,1,1,1,2,1,16},chain);
    const sparkpq::Bytes keys{1,2}, msg{3};
    const sparkpq::Signature sig{params,chain,{1},{2}};
    const auto v = engine.verify({keys},msg,sig);
    return v.status == sparkpq::Status::BackendUnavailable && !v.tag ? 0 : 1;
}
