import Foundation
import Metal
import CoreGraphics

enum RenderFailure: String, Error {
    case device, commands, shaders, buffers, encoder, gpu, pixels
}

struct Probe {
    static func render(library url: URL) throws -> CGImage {
        guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue() else { throw RenderFailure.device }
        guard let f = or_frame() else { throw RenderFailure.commands }
        defer { or_free(f) }
        let lib = try device.makeLibrary(URL: url)
        let pipeline = MTLRenderPipelineDescriptor()
        pipeline.vertexFunction = lib.makeFunction(name: "orbital_vertex")
        pipeline.fragmentFunction = lib.makeFunction(name: "orbital_fragment")
        pipeline.colorAttachments[0].pixelFormat = .rgba8Unorm
        let state = try device.makeRenderPipelineState(descriptor: pipeline)
        let w = 512, h = 288, row = w * 4
        let td = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .rgba8Unorm, width: w, height: h, mipmapped: false)
        td.storageMode = .private
        td.usage = .renderTarget
        guard let target = device.makeTexture(descriptor: td),
              let output = device.makeBuffer(length: h * row, options: .storageModeShared),
              let v = or_bytes(f,0), let i = or_bytes(f,1),
              let vb = device.makeBuffer(bytes: v, length: Int(or_length(f,0)), options: .storageModeShared),
              let ib = device.makeBuffer(bytes: i, length: Int(or_length(f,1)), options: .storageModeShared),
              let cmd = queue.makeCommandBuffer() else { throw RenderFailure.buffers }
        func p(_ n: UInt32) -> Int { Int(or_param(f,n)) }
        func val(_ n: UInt32) -> Double { Double(or_value(f,n)) }
        let pass = MTLRenderPassDescriptor()
        let color = pass.colorAttachments[0]!
        color.texture = target
        color.loadAction = .clear
        color.storeAction = .store
        color.clearColor = MTLClearColorMake(val(0),val(1),val(2),val(3))
        guard let enc = cmd.makeRenderCommandEncoder(descriptor: pass) else { throw RenderFailure.encoder }
        enc.setRenderPipelineState(state)
        let topologies: [MTLPrimitiveType] = [.point, .line, .lineStrip, .triangle, .triangleStrip]
        for k in 0..<p(4) {
            func stateParam(_ slot: UInt32) -> Int { p(5 + UInt32(k)*6 + slot) }
            func scalar(_ slot: UInt32) -> Double { val(10 + UInt32(k)*10 + slot) }
            var d = [UInt32](repeating: 0,count: 4)
            let topology = stateParam(0) - 1
            guard topologies.indices.contains(topology), or_draw(f,UInt32(k),&d) == 1 else {
                enc.endEncoding()
                throw RenderFailure.commands
            }
            enc.setViewport(MTLViewport(originX: scalar(0),originY: scalar(1),width: scalar(2),
                                        height: scalar(3),znear: scalar(4),zfar: scalar(5)))
            enc.setVertexBuffer(vb, offset: stateParam(3), index: 0)
            var transform = SIMD4<Float>(Float(scalar(6)),Float(scalar(7)),Float(scalar(8)),Float(scalar(9)))
            enc.setVertexBytes(&transform,length: MemoryLayout<SIMD4<Float>>.size,index: 1)
            let type = topologies[topology], instances = stateParam(1), base = stateParam(2)
            if d[2] == 0 {
                enc.drawPrimitives(type: type,vertexStart: Int(d[1]),vertexCount: Int(d[0]),
                                   instanceCount: instances,baseInstance: base)
            } else {
                let width = stateParam(5)
                enc.drawIndexedPrimitives(type: type,indexCount: Int(d[0]),indexType: width == 2 ? .uint16 : .uint32,
                    indexBuffer: ib,indexBufferOffset: stateParam(4)+Int(d[1])*width,instanceCount: instances,
                    baseVertex: Int(Int32(bitPattern: d[3])),baseInstance: base)
            }
        }
        enc.endEncoding()
        guard let blit = cmd.makeBlitCommandEncoder() else { throw RenderFailure.encoder }
        blit.copy(from: target,sourceSlice: 0,sourceLevel: 0,sourceOrigin: MTLOrigin(x: 0,y: 0,z: 0),
                  sourceSize: MTLSize(width: w,height: h,depth: 1),to: output,destinationOffset: 0,
                  destinationBytesPerRow: row,destinationBytesPerImage: row*h)
        blit.endEncoding()
        cmd.commit()
        cmd.waitUntilCompleted()
        guard cmd.status == .completed else { throw RenderFailure.gpu }
        let bytes = Data(bytes: output.contents(),count: h*row)
        let sun = 119*row+310*4
        let stars = (0..<(288/6*w)).filter { bytes[$0*4]>145 }.count
        // Both rows must survive the mid-pass constant update with distinct instance bases.
        for (x,y) in [(64,36),(80,36),(96,36),(80,56),(96,56)] {
            let at = y*row+x*4
            guard abs(Int(bytes[at])-130)<=1, bytes[at+1]>240, bytes[at+2]>230 else { throw RenderFailure.pixels }
        }
        guard bytes[0]<20,bytes[2]>25,bytes[sun]>220,bytes[sun+1]>175,stars>3,
              let source = CGDataProvider(data: bytes as CFData),
              let image = CGImage(width: w,height: h,bitsPerComponent: 8,bitsPerPixel: 32,bytesPerRow: row,
                    space: CGColorSpaceCreateDeviceRGB(),bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
                    provider: source,decode: nil,shouldInterpolate: true,intent: .defaultIntent)
        else { throw RenderFailure.pixels }
        return image
    }
}
