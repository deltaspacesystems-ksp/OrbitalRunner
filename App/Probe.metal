#include <metal_stdlib>
using namespace metal;
struct Input { packed_float2 xy; packed_float4 rgba; };
struct Out { float4 position [[position]]; float4 color; };
vertex Out orbital_vertex(const device Input *v [[buffer(0)]], uint id [[vertex_id]]) {
    return {float4(float2(v[id].xy),0,1),float4(v[id].rgba)};
}
fragment float4 orbital_fragment(Out in [[stage_in]]) { return in.color; }
