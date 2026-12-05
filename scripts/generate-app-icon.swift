#!/usr/bin/env swift
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

// Generates a crisp, Apple-HIG-proportioned macOS AppIcon.icns for BastionApp.app
// featuring a brushed dark titanium squircle, faceted bastion shield, gold hardware-key
// touch collar, and glowing emerald keyhole.

let srgb = CGColorSpace(name: CGColorSpace.sRGB)!

func rgba(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(colorSpace: srgb, components: [r / 255.0, g / 255.0, b / 255.0, a])!
}

func makeGradient(_ stops: [(CGFloat, CGFloat, CGFloat, CGFloat, CGFloat)]) -> CGGradient {
    let colors = stops.map { rgba($0.0, $0.1, $0.2, $0.3) } as CFArray
    let locations = stops.map { $0.4 }
    return CGGradient(colorsSpace: srgb, colors: colors, locations: locations)!
}

func setScaledShadow(
    _ ctx: CGContext,
    scale s: CGFloat,
    dx: CGFloat,
    dy: CGFloat,
    blur: CGFloat,
    color: CGColor
) {
    // CGContext.setShadow takes device-space offsets/blur, independent of CTM scale.
    ctx.setShadow(
        offset: CGSize(width: dx * s, height: dy * s),
        blur: blur * s,
        color: color
    )
}

func squirclePath(cx: CGFloat, cy: CGFloat, radius: CGFloat) -> CGPath {
    // Standard Apple macOS Big Sur+ icon silhouette: 824x824 square with straight edges
    // and continuous ~22.5% corner radius (185.4pt on 824pt body).
    let rect = CGRect(x: cx - radius, y: cy - radius, width: radius * 2, height: radius * 2)
    let corner = radius * 2 * 0.225
    return CGPath(roundedRect: rect, cornerWidth: corner, cornerHeight: corner, transform: nil)
}

func shieldPath(inset: CGFloat = 0) -> CGPath {
    let base = CGMutablePath()
    // Bottom-up CG coordinates on a 1024x1024 logical canvas
    base.move(to: CGPoint(x: 512, y: 806))
    base.addQuadCurve(to: CGPoint(x: 672, y: 786), control: CGPoint(x: 598, y: 802))
    base.addQuadCurve(to: CGPoint(x: 746, y: 742), control: CGPoint(x: 718, y: 774))
    base.addCurve(
        to: CGPoint(x: 512, y: 214),
        control1: CGPoint(x: 746, y: 510),
        control2: CGPoint(x: 668, y: 338)
    )
    base.addCurve(
        to: CGPoint(x: 278, y: 742),
        control1: CGPoint(x: 356, y: 338),
        control2: CGPoint(x: 278, y: 510)
    )
    base.addQuadCurve(to: CGPoint(x: 352, y: 786), control: CGPoint(x: 306, y: 774))
    base.addQuadCurve(to: CGPoint(x: 512, y: 806), control: CGPoint(x: 426, y: 802))
    base.closeSubpath()

    if inset <= 0 {
        return base
    }

    let anchorX: CGFloat = 512
    let anchorY: CGFloat = 528
    let sx = (234.0 - inset) / 234.0
    let sy = (296.0 - inset) / 296.0
    var transform = CGAffineTransform(translationX: anchorX, y: anchorY)
        .scaledBy(x: sx, y: sy)
        .translatedBy(x: -anchorX, y: -anchorY)
    return base.copy(using: &transform) ?? base
}

func bastionMonogramPath() -> CGPath {
    // Architectural embossed "B" integrated into the right half of the shield plate,
    // sharing the vertical center spine (x = 512) as its stem and pinching cleanly at
    // the gold collar's equator (y = 552). Rendered with .evenOdd winding.
    let path = CGMutablePath()

    // Outer "B" armor contour
    path.move(to: CGPoint(x: 512, y: 302))
    path.addLine(to: CGPoint(x: 512, y: 748))
    path.addLine(to: CGPoint(x: 586, y: 748))
    path.addCurve(
        to: CGPoint(x: 614, y: 552),
        control1: CGPoint(x: 694, y: 748),
        control2: CGPoint(x: 704, y: 588)
    )
    path.addCurve(
        to: CGPoint(x: 512, y: 302),
        control1: CGPoint(x: 676, y: 528),
        control2: CGPoint(x: 628, y: 378)
    )
    path.closeSubpath()

    // Upper recessed counter cutout (~34pt uniform titanium rib)
    path.move(to: CGPoint(x: 546, y: 584))
    path.addLine(to: CGPoint(x: 546, y: 714))
    path.addLine(to: CGPoint(x: 582, y: 714))
    path.addCurve(
        to: CGPoint(x: 582, y: 584),
        control1: CGPoint(x: 654, y: 714),
        control2: CGPoint(x: 660, y: 604)
    )
    path.closeSubpath()

    // Lower recessed counter cutout (~34pt uniform titanium rib)
    path.move(to: CGPoint(x: 546, y: 356))
    path.addLine(to: CGPoint(x: 546, y: 520))
    path.addLine(to: CGPoint(x: 584, y: 520))
    path.addCurve(
        to: CGPoint(x: 546, y: 356),
        control1: CGPoint(x: 634, y: 504),
        control2: CGPoint(x: 584, y: 402)
    )
    path.closeSubpath()

    return path
}

func keyholePath(
    cx: CGFloat = 512,
    cy: CGFloat = 558,
    headR: CGFloat = 50,
    wTop: CGFloat = 23,
    wBottom: CGFloat = 35,
    yBottom: CGFloat = 366,
    cornerR: CGFloat = 12
) -> CGPath {
    let path = CGMutablePath()
    let dy = sqrt(max(1, headR * headR - wTop * wTop))
    let rightAngle = atan2(-dy, wTop)
    let leftAngle = atan2(-dy, -wTop)

    // Counter-clockwise in bottom-up CG coordinates sweeps over the top of the circle.
    path.addArc(
        center: CGPoint(x: cx, y: cy),
        radius: headR,
        startAngle: rightAngle,
        endAngle: leftAngle,
        clockwise: false
    )
    path.addLine(to: CGPoint(x: cx - wBottom, y: yBottom + cornerR))
    path.addQuadCurve(
        to: CGPoint(x: cx - wBottom + cornerR, y: yBottom),
        control: CGPoint(x: cx - wBottom, y: yBottom)
    )
    path.addLine(to: CGPoint(x: cx + wBottom - cornerR, y: yBottom))
    path.addQuadCurve(
        to: CGPoint(x: cx + wBottom, y: yBottom + cornerR),
        control: CGPoint(x: cx + wBottom, y: yBottom)
    )
    path.closeSubpath()
    return path
}

func renderIcon(pixelSize: Int) -> CGImage {
    let s = CGFloat(pixelSize) / 1024.0
    guard let ctx = CGContext(
        data: nil,
        width: pixelSize,
        height: pixelSize,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: srgb,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        fatalError("Failed to allocate CGContext for \(pixelSize)px")
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    ctx.clear(CGRect(x: 0, y: 0, width: pixelSize, height: pixelSize))
    ctx.scaleBy(x: s, y: s)

    let squircle = squirclePath(cx: 512, cy: 512, radius: 412)

    // 1. Squircle drop shadow (standard macOS HIG elevation)
    if pixelSize >= 32 {
        ctx.saveGState()
        setScaledShadow(ctx, scale: s, dx: 0, dy: -12, blur: 26, color: rgba(0, 0, 0, 0.42))
        ctx.addPath(squircle)
        ctx.setFillColor(rgba(15, 20, 28, 1.0))
        ctx.fillPath()
        ctx.restoreGState()
    }

    // 2. Brushed dark titanium squircle base
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    let bgGradient = makeGradient([
        (37, 45, 58, 1.0, 0.0),   // #252D3A top gunmetal titanium
        (21, 27, 36, 1.0, 0.52),  // #151B24 mid slate
        (11, 15, 21, 1.0, 1.0),   // #0B0F15 bottom obsidian
    ])
    ctx.drawLinearGradient(
        bgGradient,
        start: CGPoint(x: 512, y: 924),
        end: CGPoint(x: 512, y: 100),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )

    // Ambient radial emerald reflection from the glowing core
    let ambientGlow = makeGradient([
        (16, 185, 129, 0.17, 0.0),
        (16, 185, 129, 0.06, 0.50),
        (16, 185, 129, 0.0, 1.0),
    ])
    ctx.drawRadialGradient(
        ambientGlow,
        startCenter: CGPoint(x: 512, y: 470),
        startRadius: 20,
        endCenter: CGPoint(x: 512, y: 470),
        endRadius: 390,
        options: []
    )

    // Subtle precision vault rings at larger sizes
    if pixelSize >= 128 {
        ctx.saveGState()
        ctx.setStrokeColor(rgba(148, 163, 184, 0.055))
        ctx.setLineWidth(1.5)
        for radius in [CGFloat(296), CGFloat(352)] {
            ctx.addEllipse(in: CGRect(
                x: 512 - radius,
                y: 520 - radius,
                width: radius * 2,
                height: radius * 2
            ))
            ctx.strokePath()
        }
        ctx.restoreGState()
    }

    // Inner glass/titanium top-lit edge highlight
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.setLineWidth(pixelSize <= 32 ? 10 : 6)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    let rimGradient = makeGradient([
        (255, 255, 255, 0.30, 0.0),
        (148, 163, 184, 0.09, 0.48),
        (16, 185, 129, 0.16, 1.0),
    ])
    ctx.drawLinearGradient(
        rimGradient,
        start: CGPoint(x: 512, y: 924),
        end: CGPoint(x: 512, y: 100),
        options: []
    )
    ctx.restoreGState()

    // 3. Faceted Bastion Titanium Shield
    let outerShield = shieldPath(inset: 0)
    let innerShield = shieldPath(inset: 26)

    // Outer metallic shield drop shadow
    ctx.saveGState()
    if pixelSize >= 32 {
        setScaledShadow(ctx, scale: s, dx: 0, dy: -14, blur: 28, color: rgba(0, 0, 0, 0.62))
    }
    ctx.addPath(outerShield)
    ctx.setFillColor(rgba(30, 41, 59, 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Outer shield metallic bevel fill
    ctx.saveGState()
    ctx.addPath(outerShield)
    ctx.clip()
    let shieldRimGradient = makeGradient([
        (176, 192, 212, 1.0, 0.0),  // bright top-left titanium highlight
        (100, 116, 139, 1.0, 0.38), // #64748B brushed titanium
        (51, 65, 85, 1.0, 0.72),    // #334155 mid shadow
        (30, 41, 59, 1.0, 1.0),     // #1E293B bottom-right dark steel
    ])
    ctx.drawLinearGradient(
        shieldRimGradient,
        start: CGPoint(x: 290, y: 806),
        end: CGPoint(x: 734, y: 214),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )
    ctx.restoreGState()

    // Recessed inner shield plate
    ctx.saveGState()
    ctx.addPath(innerShield)
    ctx.clip()
    let innerShieldGradient = makeGradient([
        (29, 39, 53, 1.0, 0.0),  // #1D2735 top armored slate
        (14, 20, 29, 1.0, 1.0),  // #0E141D deep bottom plate
    ])
    ctx.drawLinearGradient(
        innerShieldGradient,
        start: CGPoint(x: 512, y: 780),
        end: CGPoint(x: 512, y: 240),
        options: []
    )

    // Subtle left-half 3D facet sheen
    ctx.saveGState()
    ctx.clip(to: CGRect(x: 0, y: 0, width: 512, height: 1024))
    let facetGradient = makeGradient([
        (255, 255, 255, 0.055, 0.0),
        (255, 255, 255, 0.012, 1.0),
    ])
    ctx.drawLinearGradient(
        facetGradient,
        start: CGPoint(x: 512, y: 780),
        end: CGPoint(x: 512, y: 240),
        options: []
    )
    ctx.restoreGState()

    // Subtle embossed titanium armor-plate "B" integrated into the right half of the shield
    if pixelSize >= 32 {
        let monogram = bastionMonogramPath()

        // Raised emboss drop shadow
        ctx.saveGState()
        setScaledShadow(ctx, scale: s, dx: 2, dy: -4, blur: 8, color: rgba(0, 0, 0, 0.45))
        ctx.addPath(monogram)
        ctx.setFillColor(rgba(24, 34, 48, 0.65))
        ctx.fillPath(using: .evenOdd)
        ctx.restoreGState()

        // Brushed dark-titanium armor fill
        ctx.saveGState()
        ctx.addPath(monogram)
        ctx.clip(using: .evenOdd)
        let monogramGradient = makeGradient([
            (62, 78, 102, 0.52, 0.0),
            (44, 57, 76, 0.46, 0.50),
            (30, 41, 58, 0.42, 1.0),
        ])
        ctx.drawLinearGradient(
            monogramGradient,
            start: CGPoint(x: 512, y: 748),
            end: CGPoint(x: 512, y: 302),
            options: []
        )
        ctx.restoreGState()

        // Machined specular bevel hairline
        if pixelSize >= 64 {
            ctx.saveGState()
            ctx.addPath(monogram)
            ctx.setLineWidth(2.2)
            ctx.replacePathWithStrokedPath()
            ctx.clip()
            let bevelGradient = makeGradient([
                (190, 210, 232, 0.24, 0.0),
                (148, 163, 184, 0.12, 0.55),
                (52, 211, 153, 0.12, 1.0),
            ])
            ctx.drawLinearGradient(
                bevelGradient,
                start: CGPoint(x: 512, y: 748),
                end: CGPoint(x: 680, y: 302),
                options: []
            )
            ctx.restoreGState()
        }
    }

    // Subtle center spine highlight on larger sizes (ties left facet and right "B" stem)
    if pixelSize >= 128 {
        ctx.saveGState()
        ctx.setStrokeColor(rgba(255, 255, 255, 0.075))
        ctx.setLineWidth(1.5)
        ctx.move(to: CGPoint(x: 512, y: 778))
        ctx.addLine(to: CGPoint(x: 512, y: 242))
        ctx.strokePath()
        ctx.restoreGState()
    }
    ctx.restoreGState()

    // Subtle emerald-to-gold hairline around inner shield perimeter
    ctx.saveGState()
    ctx.addPath(innerShield)
    ctx.setLineWidth(pixelSize <= 32 ? 6.0 : 3.5)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    let hairlineGradient = makeGradient([
        (52, 211, 153, 0.45, 0.0),
        (245, 158, 11, 0.34, 1.0),
    ])
    ctx.drawLinearGradient(
        hairlineGradient,
        start: CGPoint(x: 512, y: 780),
        end: CGPoint(x: 512, y: 240),
        options: []
    )
    ctx.restoreGState()

    // 4. Gold YubiKey Touch Collar
    let collarCenter = CGPoint(x: 512, y: 558)
    let collarOuterR: CGFloat = 104
    let collarInnerR: CGFloat = 80

    let collarPath = CGMutablePath()
    collarPath.addEllipse(in: CGRect(
        x: collarCenter.x - collarOuterR,
        y: collarCenter.y - collarOuterR,
        width: collarOuterR * 2,
        height: collarOuterR * 2
    ))
    collarPath.addEllipse(in: CGRect(
        x: collarCenter.x - collarInnerR,
        y: collarCenter.y - collarInnerR,
        width: collarInnerR * 2,
        height: collarInnerR * 2
    ))

    // Collar drop shadow
    ctx.saveGState()
    if pixelSize >= 32 {
        setScaledShadow(ctx, scale: s, dx: 0, dy: -5, blur: 12, color: rgba(0, 0, 0, 0.50))
    }
    ctx.addPath(collarPath)
    ctx.setFillColor(rgba(180, 83, 9, 1.0))
    ctx.fillPath(using: .evenOdd)
    ctx.restoreGState()

    // Collar brushed 24k gold gradient
    ctx.saveGState()
    ctx.addPath(collarPath)
    ctx.clip(using: .evenOdd)
    let goldGradient = makeGradient([
        (254, 240, 138, 1.0, 0.0),  // #FEF08A specular gold
        (245, 158, 11, 1.0, 0.45),  // #F59E0B warm 24k gold
        (180, 83, 9, 1.0, 1.0),     // #B45309 deep bronze-gold
    ])
    ctx.drawLinearGradient(
        goldGradient,
        start: CGPoint(x: collarCenter.x - 85, y: collarCenter.y + 85),
        end: CGPoint(x: collarCenter.x + 85, y: collarCenter.y - 85),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )
    ctx.restoreGState()

    // Outer specular gold ring edge
    if pixelSize >= 64 {
        ctx.saveGState()
        ctx.setStrokeColor(rgba(254, 243, 199, 0.45))
        ctx.setLineWidth(2.0)
        ctx.addEllipse(in: CGRect(
            x: collarCenter.x - collarOuterR + 1,
            y: collarCenter.y - collarOuterR + 1,
            width: (collarOuterR - 1) * 2,
            height: (collarOuterR - 1) * 2
        ))
        ctx.strokePath()
        ctx.restoreGState()
    }

    // Dark recessed socket inside the gold collar
    ctx.saveGState()
    ctx.addEllipse(in: CGRect(
        x: collarCenter.x - collarInnerR,
        y: collarCenter.y - collarInnerR,
        width: collarInnerR * 2,
        height: collarInnerR * 2
    ))
    ctx.setFillColor(rgba(10, 15, 22, 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Precision dark channel cutout around the keyhole so the blade cleanly breaks the gold collar
    let cutout = keyholePath(
        cx: 512,
        cy: 558,
        headR: 58,
        wTop: 31,
        wBottom: 43,
        yBottom: 358,
        cornerR: 15
    )
    ctx.saveGState()
    ctx.addPath(cutout)
    ctx.setFillColor(rgba(11, 16, 24, 0.96))
    ctx.fillPath()
    ctx.restoreGState()

    // 5. Unified Glowing Emerald Hardware-Key Keyhole
    let keyhole = keyholePath()

    // Luminous emerald outer bloom
    ctx.saveGState()
    if pixelSize >= 32 {
        setScaledShadow(ctx, scale: s, dx: 0, dy: 0, blur: 28, color: rgba(16, 185, 129, 0.80))
    }
    ctx.addPath(keyhole)
    ctx.setFillColor(rgba(16, 185, 129, 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Keyhole emerald gradient body
    ctx.saveGState()
    ctx.addPath(keyhole)
    ctx.clip()
    let emeraldGradient = makeGradient([
        (167, 243, 208, 1.0, 0.0),  // #A7F3D0 radiant mint top
        (16, 185, 129, 1.0, 0.45),  // #10B981 rich emerald
        (5, 150, 105, 1.0, 1.0),    // #059669 deep jade bottom
    ])
    ctx.drawLinearGradient(
        emeraldGradient,
        start: CGPoint(x: 512, y: 608),
        end: CGPoint(x: 512, y: 366),
        options: []
    )

    if pixelSize >= 64 {
        // Subtle hardware-token contact trace inside the glowing keyhole
        ctx.saveGState()
        ctx.setStrokeColor(rgba(236, 253, 245, 0.58))
        ctx.setLineWidth(6.0)
        ctx.setLineCap(.round)
        ctx.move(to: CGPoint(x: 512, y: 558))
        ctx.addLine(to: CGPoint(x: 512, y: 414))
        ctx.strokePath()

        ctx.setFillColor(rgba(236, 253, 245, 0.72))
        ctx.addEllipse(in: CGRect(x: 512 - 11, y: 558 - 11, width: 22, height: 22))
        ctx.fillPath()
        ctx.restoreGState()

        // Crisp inner specular rim along keyhole edge
        ctx.saveGState()
        ctx.addPath(keyhole)
        ctx.setStrokeColor(rgba(236, 253, 245, 0.65))
        ctx.setLineWidth(3.0)
        ctx.strokePath()
        ctx.restoreGState()
    }
    ctx.restoreGState()

    // End squircle clip
    ctx.restoreGState()

    guard let image = ctx.makeImage() else {
        fatalError("Failed to create CGImage for \(pixelSize)px")
    }
    return image
}

func writePNG(_ image: CGImage, to url: URL, dpi: Double) throws {
    guard let destination = CGImageDestinationCreateWithURL(
        url as CFURL,
        UTType.png.identifier as CFString,
        1,
        nil
    ) else {
        throw NSError(domain: "BastionIconGen", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Failed to create PNG destination at \(url.path)"
        ])
    }
    let props: [CFString: Any] = [
        kCGImagePropertyDPIWidth: dpi,
        kCGImagePropertyDPIHeight: dpi,
    ]
    CGImageDestinationAddImage(destination, image, props as CFDictionary)
    if !CGImageDestinationFinalize(destination) {
        throw NSError(domain: "BastionIconGen", code: 2, userInfo: [
            NSLocalizedDescriptionKey: "Failed to finalize PNG at \(url.path)"
        ])
    }
}

// Parse CLI arguments
var outputPath: String?
var previewDir: String?

let args = Array(CommandLine.arguments.dropFirst())
var idx = 0
while idx < args.count {
    let arg = args[idx]
    if arg == "--preview-dir", idx + 1 < args.count {
        previewDir = args[idx + 1]
        idx += 2
    } else if outputPath == nil {
        outputPath = arg
        idx += 1
    } else {
        fputs("Unexpected argument: \(arg)\n", stderr)
        exit(2)
    }
}

let scriptURL = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
let defaultRepoRoot = scriptURL.deletingLastPathComponent().deletingLastPathComponent()
let resolvedOutputURL = URL(
    fileURLWithPath: outputPath ?? defaultRepoRoot.appendingPathComponent("macos/BastionApp/Resources/AppIcon.icns").path
).standardizedFileURL

let fm = FileManager.default
let tempRoot = fm.temporaryDirectory.appendingPathComponent("bastion-icon-\(UUID().uuidString)", isDirectory: true)
let iconsetDir = tempRoot.appendingPathComponent("AppIcon.iconset", isDirectory: true)

do {
    try fm.createDirectory(at: iconsetDir, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: tempRoot) }

    let specs: [(name: String, pixels: Int, dpi: Double)] = [
        ("icon_16x16.png", 16, 72),
        ("icon_16x16@2x.png", 32, 144),
        ("icon_32x32.png", 32, 72),
        ("icon_32x32@2x.png", 64, 144),
        ("icon_128x128.png", 128, 72),
        ("icon_128x128@2x.png", 256, 144),
        ("icon_256x256.png", 256, 72),
        ("icon_256x256@2x.png", 512, 144),
        ("icon_512x512.png", 512, 72),
        ("icon_512x512@2x.png", 1024, 144),
    ]

    var cache: [Int: CGImage] = [:]
    for spec in specs {
        let img = cache[spec.pixels] ?? {
            let rendered = renderIcon(pixelSize: spec.pixels)
            cache[spec.pixels] = rendered
            return rendered
        }()
        try writePNG(img, to: iconsetDir.appendingPathComponent(spec.name), dpi: spec.dpi)
    }

    if let previewDir {
        let previewURL = URL(fileURLWithPath: previewDir, isDirectory: true)
        try fm.createDirectory(at: previewURL, withIntermediateDirectories: true)
        for previewName in ["icon_512x512@2x.png", "icon_32x32.png"] {
            let src = iconsetDir.appendingPathComponent(previewName)
            let dst = previewURL.appendingPathComponent(previewName)
            if fm.fileExists(atPath: dst.path) {
                try fm.removeItem(at: dst)
            }
            try fm.copyItem(at: src, to: dst)
        }
    }

    try fm.createDirectory(at: resolvedOutputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
    proc.arguments = ["-c", "icns", iconsetDir.path, "-o", resolvedOutputURL.path]
    let errPipe = Pipe()
    proc.standardError = errPipe
    try proc.run()
    proc.waitUntilExit()

    if proc.terminationStatus != 0 {
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        let errMsg = String(data: errData, encoding: .utf8) ?? "unknown error"
        fputs("iconutil failed (status \(proc.terminationStatus)): \(errMsg)\n", stderr)
        exit(proc.terminationStatus)
    }

    print("[bastion-fs] Generated \(resolvedOutputURL.path)")
} catch {
    fputs("Error generating icon: \(error)\n", stderr)
    exit(1)
}
