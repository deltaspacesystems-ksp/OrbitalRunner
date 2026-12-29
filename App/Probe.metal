#include <metal_stdlib>
using namespace metal;
struct Input { packed_float2 xy; packed_float4 rgba; };
struct Out { float4 position [[position]]; float4 color; float size [[point_size]]; };
vertex Out orbital_vertex(const device Input *v [[buffer(0)]], constant float4 &transform [[buffer(1)]],
                          uint id [[vertex_id]], uint instance [[instance_id]]) {
    float2 xy = float2(v[id].xy) + transform.xy + float(instance) * transform.zw;
    return {float4(xy,0,1),float4(v[id].rgba),1.0f};
}
fragment float4 orbital_fragment(Out in [[stage_in]]) { return in.color; }
