import CoreBluetooth
import Foundation
import os.log
#if SWIFT_PACKAGE
import PrivacyMeshCore
#endif

/// BLE peripheral + central.
/// Cover advertisement uses the standard Battery Service UUID (0x180F) so
/// the mesh is deniable as a common peripheral. The data-channel
/// characteristic UUID is HKDF(master, "ble-uuid-" + daysSinceEpoch).
/// Service UUID rotates daily to prevent passive enumeration. Peers
/// negotiate using the LXMF announce handshake after connecting.
final class BleBearer: NSObject {
    static let coverServiceUUID = CBUUID(string: "180F")

    /// Fragment header: 1 magic 0xF1 + 2-byte BE msgId + 2-byte BE total + 2-byte BE offset + payload.
    static let fragMagic: UInt8 = BleReassembly.fragMagic
    static let fragHeader = BleReassembly.fragHeader
    static let maxPacket = BleReassembly.maxPacket
    static let maxInflightPerPeer = BleReassembly.maxInflightPerPeer
    static let reassemblyTimeout: TimeInterval = BleReassembly.reassemblyTimeout
    static let defaultMtu = BleReassembly.defaultMtu

    var onPacket: ((Data) -> Void)?
    private let assembler = BleReassembly()
    private var peripheralManager: CBPeripheralManager?
    private var centralManager: CBCentralManager?
    private var packetCharacteristic: CBMutableCharacteristic?
    private var connectedPeripherals: [UUID: CBPeripheral] = [:]
    private var writeChars: [UUID: CBCharacteristic] = [:]
    private var writeMtus: [UUID: Int] = [:]
    private var nextMsgId: UInt16 = 0
    private var started = false
    private var advertising = false
    private let bleQueue = DispatchQueue(label: "com.privacymesh.ble", qos: .utility)
    private let log = OSLog(subsystem: "com.privacymesh.ios.tunnel", category: "ble")
    private let packetCharUUID: CBUUID

    /// False when scanning only (no established peripheral / no subscribers).
    var canSend: Bool {
        advertising && !(packetCharacteristic?.subscribedCentrals?.isEmpty ?? true)
            || !writeChars.isEmpty
    }

    override init() {
        packetCharUUID = BleBearer.dailyCharacteristicUUID()
        super.init()
    }

    func start() {
        started = true
        peripheralManager = CBPeripheralManager(delegate: self, queue: bleQueue)
        centralManager = CBCentralManager(delegate: self, queue: bleQueue)
    }

    func stop() {
        started = false
        peripheralManager?.stopAdvertising()
        centralManager?.stopScan()
        connectedPeripherals.values.forEach { centralManager?.cancelPeripheralConnection($0) }
        connectedPeripherals.removeAll()
        writeChars.removeAll()
        writeMtus.removeAll()
        assembler.discardAll()
        advertising = false
    }

    @discardableResult
    func send(_ packet: Data) -> Bool {
        guard canSend else { return false }
        nextMsgId &+= 1
        let msgId = nextMsgId
        var ok = false
        if let pm = peripheralManager, let ch = packetCharacteristic,
           !(ch.subscribedCentrals?.isEmpty ?? true) {
            let mtu = max(Self.fragHeader + 1, pm.maximumUpdateValueLength > 0 ? pm.maximumUpdateValueLength : Self.defaultMtu)
            let chunks = fragment(packet, mtu: mtu, msgId: msgId)
            for c in chunks {
                pm.updateValue(c, for: ch, onSubscribedCentrals: nil)
            }
            ok = true
        }
        for (id, ch) in writeChars {
            guard let p = connectedPeripherals[id] else { continue }
            let negotiated = writeMtus[id] ?? Self.defaultMtu
            let mtu = max(Self.fragHeader + 1, negotiated > 0 ? negotiated : Self.defaultMtu)
            let chunks = fragment(packet, mtu: mtu, msgId: msgId)
            for c in chunks {
                p.writeValue(c, for: ch, type: .withoutResponse)
            }
            ok = true
        }
        return ok
    }

    func fragment(_ packet: Data, mtu: Int, msgId: UInt16) -> [Data] {
        BleReassembly.fragment(packet, mtu: mtu, msgId: msgId)
    }

    private func ingestFragment(_ data: Data, from id: UUID) {
        if let assembled = assembler.ingest(data, from: id) {
            onPacket?(assembled)
        }
        bleQueue.asyncAfter(deadline: .now() + Self.reassemblyTimeout) { [weak self] in
            self?.assembler.expireStale()
        }
    }

    private func discardPeer(_ id: UUID) {
        assembler.discardPeer(id)
    }

    /// Daily rotating GATT characteristic UUID (RFC 4122 version 4 bits).
    private static func dailyCharacteristicUUID(now: Date = Date()) -> CBUUID {
        let day = Int64(now.timeIntervalSince1970 / 86_400)
        let raw = HkdfHelper.derive(
            ikm: Data("privacymesh-ble-daily-v1".utf8),
            info: "ble-uuid-\(day)",
            length: 16
        )
        var bytes = [UInt8](raw)
        bytes[6] = (bytes[6] & 0x0f) | 0x40
        bytes[8] = (bytes[8] & 0x3f) | 0x80
        let uuid = UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        ))
        return CBUUID(nsuuid: uuid)
    }
}

extension BleBearer: CBPeripheralManagerDelegate {
    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard peripheral.state == .poweredOn, started else { return }
        let props: CBCharacteristicProperties = [.writeWithoutResponse, .write, .notify]
        let perms: CBAttributePermissions = [.writeable, .readable]
        let ch = CBMutableCharacteristic(type: packetCharUUID, properties: props, value: nil, permissions: perms)
        packetCharacteristic = ch
        let service = CBMutableService(type: Self.coverServiceUUID, primary: true)
        service.characteristics = [ch]
        peripheral.removeAllServices()
        peripheral.add(service)
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        guard error == nil else { return }
        // Omit CBAdvertisementDataLocalNameKey — no "PrivacyMesh" local name.
        peripheral.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey: [Self.coverServiceUUID],
        ])
        advertising = true
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for req in requests {
            if let v = req.value { ingestFragment(v, from: req.central.identifier) }
            peripheral.respond(to: req, withResult: .success)
        }
    }
}

extension BleBearer: CBCentralManagerDelegate, CBPeripheralDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central.state == .poweredOn, started else { return }
        central.scanForPeripherals(withServices: [Self.coverServiceUUID], options: [
            CBCentralManagerScanOptionAllowDuplicatesKey: false,
        ])
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        if connectedPeripherals[peripheral.identifier] != nil { return }
        peripheral.delegate = self
        connectedPeripherals[peripheral.identifier] = peripheral
        central.connect(peripheral)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        let mtu = peripheral.maximumWriteValueLength(for: .withoutResponse)
        writeMtus[peripheral.identifier] = mtu > 0 ? mtu : Self.defaultMtu
        peripheral.discoverServices([Self.coverServiceUUID])
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        connectedPeripherals.removeValue(forKey: peripheral.identifier)
        writeChars.removeValue(forKey: peripheral.identifier)
        writeMtus.removeValue(forKey: peripheral.identifier)
        discardPeer(peripheral.identifier)
        if started { central.connect(peripheral) }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        peripheral.services?.forEach { peripheral.discoverCharacteristics([packetCharUUID], for: $0) }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        service.characteristics?.forEach { ch in
            if ch.uuid == packetCharUUID {
                writeChars[peripheral.identifier] = ch
                peripheral.setNotifyValue(true, for: ch)
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        if let v = characteristic.value { ingestFragment(v, from: peripheral.identifier) }
    }
}
