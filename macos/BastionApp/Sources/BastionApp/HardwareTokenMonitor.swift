import CryptoTokenKit
import Foundation
import IOKit

/// Zero-idle-CPU macOS hardware token monitor combining:
/// 1. `IOKit` USB device attach/detach notifications (`IOUSBHostDevice`) — catches YubiKeys even
///    when PIV is disabled and only the OpenPGP CCID interface is enabled.
/// 2. `CryptoTokenKit` (`TKTokenWatcher`) — catches smartcard insertions/removals in external readers.
@MainActor
final class HardwareTokenMonitor {
    private let onHardwareChange: @MainActor () -> Void
    private var notificationPort: IONotificationPortRef?
    private var addedIterator: io_iterator_t = 0
    private var removedIterator: io_iterator_t = 0
    private var tokenWatcher: TKTokenWatcher?
    private var isStopped: Bool = false

    init(onHardwareChange: @escaping @MainActor () -> Void) {
        self.onHardwareChange = onHardwareChange
        startIOKitUSBWatcher()
        startCryptoTokenKitWatcher()
    }

    private func startIOKitUSBWatcher() {
        guard let port = IONotificationPortCreate(kIOMainPortDefault) else {
            return
        }
        notificationPort = port
        IONotificationPortSetDispatchQueue(port, DispatchQueue.main)

        let refcon = Unmanaged.passUnretained(self).toOpaque()

        if let matchAdded = IOServiceMatching("IOUSBHostDevice") {
            let kr = IOServiceAddMatchingNotification(
                port,
                kIOFirstMatchNotification,
                matchAdded,
                ioKitHardwareCallback,
                refcon,
                &addedIterator
            )
            if kr == KERN_SUCCESS {
                Self.drainIterator(addedIterator)
            }
        }

        if let matchRemoved = IOServiceMatching("IOUSBHostDevice") {
            let kr = IOServiceAddMatchingNotification(
                port,
                kIOTerminatedNotification,
                matchRemoved,
                ioKitHardwareCallback,
                refcon,
                &removedIterator
            )
            if kr == KERN_SUCCESS {
                Self.drainIterator(removedIterator)
            }
        }
    }

    private func startCryptoTokenKitWatcher() {
        let watcher = TKTokenWatcher()
        watcher.setInsertionHandler { [weak self, weak watcher] tokenID in
            Task { @MainActor [weak self] in
                self?.notifyChanged()
            }
            watcher?.addRemovalHandler({ [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.notifyChanged()
                }
            }, forTokenID: tokenID)
        }
        self.tokenWatcher = watcher
    }

    fileprivate func notifyChanged() {
        guard !isStopped else { return }
        onHardwareChange()
    }

    fileprivate nonisolated static func drainIterator(_ iterator: io_iterator_t) {
        guard iterator != 0 else { return }
        while true {
            let service = IOIteratorNext(iterator)
            if service == 0 {
                break
            }
            IOObjectRelease(service)
        }
    }

    func stop() {
        guard !isStopped else { return }
        isStopped = true
        tokenWatcher = nil
        if addedIterator != 0 {
            IOObjectRelease(addedIterator)
            addedIterator = 0
        }
        if removedIterator != 0 {
            IOObjectRelease(removedIterator)
            removedIterator = 0
        }
        if let port = notificationPort {
            IONotificationPortDestroy(port)
            notificationPort = nil
        }
    }
}

private func ioKitHardwareCallback(refcon: UnsafeMutableRawPointer?, iterator: io_iterator_t) {
    HardwareTokenMonitor.drainIterator(iterator)
    guard let refcon else { return }
    let monitor = Unmanaged<HardwareTokenMonitor>.fromOpaque(refcon).takeUnretainedValue()
    MainActor.assumeIsolated {
        monitor.notifyChanged()
    }
}
