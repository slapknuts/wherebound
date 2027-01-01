// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

// Draws the app icon. Run: scripts/icon.sh
import AppKit

func draw(_ px: Int) -> Data {
    let space = CGColorSpace(name: CGColorSpace.sRGB)!
    let g = CGContext(data: nil, width: px, height: px, bitsPerComponent: 8, bytesPerRow: 0, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    func color(_ hex: Int) -> CGColor { CGColor(colorSpace: space, components: [CGFloat(hex >> 16 & 255) / 255, CGFloat(hex >> 8 & 255) / 255, CGFloat(hex & 255) / 255, 1])! }
    // The design uses a 1024 canvas with the origin at the top left.
    let s = CGFloat(px) / 1024
    g.translateBy(x: 0, y: CGFloat(px)); g.scaleBy(x: s, y: -s)
    g.interpolationQuality = .high; g.setLineJoin(.round)

    g.saveGState()
    g.addPath(CGPath(roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 185, cornerHeight: 185, transform: nil)); g.clip()
    g.drawLinearGradient(CGGradient(colorsSpace: space, colors: [color(0x2B3440), color(0x12171E)] as CFArray, locations: [0, 1])!, start: CGPoint(x: 0, y: 100), end: CGPoint(x: 0, y: 924), options: [])
    g.restoreGState()

    let arrow = CGMutablePath()
    arrow.addLines(between: [(172, 512), (272, 422), (272, 488), (752, 488), (752, 422), (852, 512), (752, 602), (752, 536), (272, 536), (272, 602)].map { CGPoint(x: $0.0, y: $0.1) })
    arrow.closeSubpath()

    // The circle has its own layer, so the gap around the arrow shows the background.
    g.beginTransparencyLayer(auxiliaryInfo: nil)
    g.setStrokeColor(color(0x2FD3B5)); g.setLineWidth(44)
    g.strokeEllipse(in: CGRect(x: 512 - 276, y: 512 - 276, width: 552, height: 552))
    g.setBlendMode(.clear); g.setLineWidth(48)
    g.addPath(arrow); g.drawPath(using: .fillStroke)
    g.endTransparencyLayer()

    g.setFillColor(color(0xFFFFFF)); g.setStrokeColor(color(0xFFFFFF)); g.setLineWidth(10)
    g.addPath(arrow); g.drawPath(using: .fillStroke)
    return NSBitmapImageRep(cgImage: g.makeImage()!).representation(using: .png, properties: [:])!
}

let folder = URL(fileURLWithPath: CommandLine.arguments[1])
for size in [16, 32, 128, 256, 512] {
    try draw(size).write(to: folder.appendingPathComponent("icon_\(size)x\(size).png"))
    try draw(size * 2).write(to: folder.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
