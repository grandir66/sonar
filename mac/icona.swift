// Disegna l'icona dell'app: un nodo al centro che raggiunge tre reti.
import Cocoa
let d = CommandLine.arguments[1]
for (n, p) in [("16x16", 16), ("16x16@2x", 32), ("32x32", 32), ("32x32@2x", 64), ("128x128", 128), ("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512), ("512x512", 512), ("512x512@2x", 1024)] {
    let r = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: p, pixelsHigh: p, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: r)
    let s = CGFloat(p) / 100
    NSColor(red: 0.08, green: 0.15, blue: 0.23, alpha: 1).setFill()
    NSBezierPath(roundedRect: NSRect(x: 8*s, y: 8*s, width: 84*s, height: 84*s), xRadius: 19*s, yRadius: 19*s).fill()
    NSColor.white.setStroke()
    let l = NSBezierPath(); l.lineWidth = 5*s
    for (x, y) in [(28.0, 30.0), (72.0, 30.0), (50.0, 76.0)] { l.move(to: NSPoint(x: 50*s, y: 48*s)); l.line(to: NSPoint(x: x*s, y: y*s)) }
    l.stroke()
    NSColor.white.setFill()
    for (x, y) in [(28.0, 30.0), (72.0, 30.0), (50.0, 76.0)] { NSBezierPath(ovalIn: NSRect(x: (x-9)*s, y: (y-9)*s, width: 18*s, height: 18*s)).fill() }
    NSColor(red: 1, green: 0.82, blue: 0.25, alpha: 1).setFill()
    NSBezierPath(ovalIn: NSRect(x: 36*s, y: 34*s, width: 28*s, height: 28*s)).fill()
    try! r.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(d)/icon_\(n).png"))
}
