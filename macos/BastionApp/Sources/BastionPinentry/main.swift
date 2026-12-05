import AppKit
import Foundation

// Native macOS AppKit Assuan pinentry helper for bastion-fs (`bastion-pinentry`).
// Speaks GnuPG's standard pinentry protocol over stdin/stdout so `gpg-agent` / `scdaemon`
// (including physical YubiKey OpenPGP Cards) displays a floating native macOS PIN window
// without ever attaching `pinentry-curses` to a Terminal TTY.

final class PinentryState {
    var title: String = "Bastion — YubiKey OpenPGP PIN"
    var desc: String = "Please enter your OpenPGP PIN."
    var prompt: String = "PIN:"
    var errorText: String? = nil
    var okLabel: String = "Unlock"
    var cancelLabel: String = "Cancel"

    func reset() {
        title = "Bastion — YubiKey OpenPGP PIN"
        desc = "Please enter your OpenPGP PIN."
        prompt = "PIN:"
        errorText = nil
        okLabel = "Unlock"
        cancelLabel = "Cancel"
    }
}

func assuanUnescape(_ input: String) -> String {
    var bytes: [UInt8] = []
    let utf8 = Array(input.utf8)
    var i = 0
    while i < utf8.count {
        if utf8[i] == UInt8(ascii: "%"), i + 2 < utf8.count,
           let hi = hexVal(utf8[i + 1]),
           let lo = hexVal(utf8[i + 2])
        {
            bytes.append((hi << 4) | lo)
            i += 3
        } else {
            bytes.append(utf8[i])
            i += 1
        }
    }
    return String(decoding: bytes, as: UTF8.self)
}

func hexVal(_ byte: UInt8) -> UInt8? {
    switch byte {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): return byte - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): return byte - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A")...UInt8(ascii: "F"): return byte - UInt8(ascii: "A") + 10
    default: return nil
    }
}

func assuanEscapeData(_ input: String) -> String {
    var out = ""
    out.reserveCapacity(input.count)
    for scalar in input.unicodeScalars {
        switch scalar {
        case "%": out.append("%25")
        case "\r": out.append("%0D")
        case "\n": out.append("%0A")
        default: out.unicodeScalars.append(scalar)
        }
    }
    return out
}

func stripAccelerator(_ label: String) -> String {
    label.replacingOccurrences(of: "_", with: "")
}

func writeLine(_ line: String) {
    if let data = (line + "\n").data(using: .utf8) {
        FileHandle.standardOutput.write(data)
    }
    fflush(stdout)
}

@MainActor
func ensureAppInitialized() {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.activate(ignoringOtherApps: true)
}

@MainActor
func promptForPin(state: PinentryState) -> String? {
    ensureAppInitialized()

    let alert = NSAlert()
    alert.alertStyle = .informational
    alert.messageText = state.title

    var infoParts: [String] = []
    if let err = state.errorText, !err.isEmpty {
        infoParts.append("⚠️ \(err)")
    }
    if !state.desc.isEmpty {
        infoParts.append(state.desc)
    }
    alert.informativeText = infoParts.joined(separator: "\n\n")

    let container = NSView(frame: NSRect(x: 0, y: 0, width: 300, height: 48))
    let label = NSTextField(labelWithString: state.prompt)
    label.frame = NSRect(x: 0, y: 28, width: 300, height: 18)
    label.font = NSFont.systemFont(ofSize: 12, weight: .medium)

    let secureField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
    secureField.placeholderString = "Enter PIN"
    container.addSubview(label)
    container.addSubview(secureField)

    alert.accessoryView = container
    alert.addButton(withTitle: state.okLabel.isEmpty ? "Unlock" : state.okLabel)
    alert.addButton(withTitle: state.cancelLabel.isEmpty ? "Cancel" : state.cancelLabel)

    alert.window.level = .floating
    alert.window.initialFirstResponder = secureField
    alert.layout()
    alert.window.makeFirstResponder(secureField)

    let response = alert.runModal()
    if response == .alertFirstButtonReturn {
        let pin = secureField.stringValue
        secureField.stringValue = ""
        return pin
    }
    secureField.stringValue = ""
    return nil
}

@MainActor
func promptConfirm(state: PinentryState, oneButton: Bool) -> Bool {
    ensureAppInitialized()

    let alert = NSAlert()
    alert.alertStyle = .informational
    alert.messageText = state.title
    alert.informativeText = state.desc
    alert.addButton(withTitle: state.okLabel.isEmpty ? "OK" : state.okLabel)
    if !oneButton {
        alert.addButton(withTitle: state.cancelLabel.isEmpty ? "Cancel" : state.cancelLabel)
    }
    alert.window.level = .floating
    let response = alert.runModal()
    return response == .alertFirstButtonReturn
}

// Assuan protocol main loop (runs on main thread so AppKit modals execute natively).
let state = PinentryState()
writeLine("OK Pleased to meet you")

while let rawLine = readLine(strippingNewline: true) {
    let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty || trimmed.hasPrefix("#") {
        continue
    }

    let parts = trimmed.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
    let cmd = parts[0].uppercased()
    let arg = parts.count > 1 ? String(parts[1]) : ""

    switch cmd {
    case "BYE":
        writeLine("OK closing connection")
        exit(0)
    case "RESET":
        state.reset()
        writeLine("OK")
    case "NOP", "OPTION", "SETQUALITYBAR", "SETQUALITYBAR_TT",
         "SETREPEAT", "SETREPEATERROR", "SETREPEATOK", "SETNOTOK",
         "SETKEYINFO", "SETGENPIN", "SETGENPIN_TT":
        writeLine("OK")
    case "SETTITLE":
        let val = assuanUnescape(arg)
        if !val.isEmpty { state.title = val }
        writeLine("OK")
    case "SETDESC":
        state.desc = assuanUnescape(arg)
        writeLine("OK")
    case "SETPROMPT":
        let val = stripAccelerator(assuanUnescape(arg))
        if !val.isEmpty { state.prompt = val }
        writeLine("OK")
    case "SETERROR":
        let val = assuanUnescape(arg)
        state.errorText = val.isEmpty ? nil : val
        writeLine("OK")
    case "SETOK":
        let val = stripAccelerator(assuanUnescape(arg))
        if !val.isEmpty { state.okLabel = val }
        writeLine("OK")
    case "SETCANCEL":
        let val = stripAccelerator(assuanUnescape(arg))
        if !val.isEmpty { state.cancelLabel = val }
        writeLine("OK")
    case "GETINFO":
        switch arg.lowercased() {
        case "pid":
            writeLine("D \(ProcessInfo.processInfo.processIdentifier)")
            writeLine("OK")
        case "version":
            writeLine("D 0.1.0")
            writeLine("OK")
        case "flavor":
            writeLine("D cocoa:bastion")
            writeLine("OK")
        case "ttyinfo":
            writeLine("D - - -")
            writeLine("OK")
        default:
            writeLine("OK")
        }
    case "GETPIN":
        let result: String? = MainActor.assumeIsolated {
            promptForPin(state: state)
        }
        state.errorText = nil
        if let pin = result {
            if !pin.isEmpty {
                writeLine("D \(assuanEscapeData(pin))")
            }
            writeLine("OK")
        } else {
            writeLine("ERR 83886179 Operation cancelled <Pinentry>")
        }
    case "CONFIRM":
        let oneButton = arg.contains("--one-button")
        let confirmed: Bool = MainActor.assumeIsolated {
            promptConfirm(state: state, oneButton: oneButton)
        }
        if confirmed {
            writeLine("OK")
        } else {
            writeLine("ERR 83886179 Operation cancelled <Pinentry>")
        }
    case "MESSAGE":
        _ = MainActor.assumeIsolated {
            promptConfirm(state: state, oneButton: true)
        }
        writeLine("OK")
    default:
        writeLine("OK")
    }
}
