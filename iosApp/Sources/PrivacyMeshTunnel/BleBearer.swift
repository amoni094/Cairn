import CoreBluetooth
import CryptoKit
import Foundation
#if SWIFT_PACKAGE
import PrivacyMeshCore
#endif

/// BLE peripheral + central. Service UUID is SHA-256("privacymesh-ble-v1") as RFC-4122 UUID.
/// 448-byte Sphinx packets are fragmented over WRITE_WITHOUT_RESPONSE.
final class BleBearer: NSObject {
    static let serviceUUID: CBUUID = {
        let digest = SHA256.hash(data: Data("privacymesh-ble-v1".utf8))
        var bytes = Array(digest.prefix(16))
        bytes[6] = (bytes[6] & 0x0f) | 0x50
        bytes[8] = (bytes[8] & 0x3f) | 0x80
        let uuid = UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        ))
        return CBUUID(nsuuid: uuid)
    }()

    static let packetCharUUID: CBUUID = {
        let digest = SHA256.hash(data: Data("privacymesh-ble-v1-pkt".utf8))
        var bytes = Array(digest.prefix(16))
        bytes[6] = (bytes[6] & 0x0f) | 0x50
        bytes[8] = (bytes[8] & 0x3f) | 0x80
        let uuid = UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        ))
        return CBUUID(nsuuid: uuid)
    }()

    /// Fragment header: 1 magic 0xF1 + 2-byte BE total + 2-byte BE offset + payload.
    static let fragMagic: UInt8 = 0xF1
    static let fragHeader = 5

    var onPacket: ((Data) -> Void)?
    private var peripheralManager: CBPeripheralManager?
    private var centralManager: CBCentralManager?
    private var packetCharacteristic: CBMutableCharacteristic?
    private var connectedPeripherals: [UUID: CBPeripheral] = [:]
    private var writeChars: [UUID: CBCharacteristic] = [:]
    private var reassembly: [UUID: (total: Int, buf: Data)] = [:]
    private var started = false
    private var advertising = false

    /// False when scanning only (no established peripheral / no subscribers).
    var canSend: Bool {
        advertising && !(packetCharacteristic?.subscribedCentrals?.isEmpty ?? true)
            || !writeChars.isEmpty
    }

    func start() {
        started = true
        peripheralManager = CBPeripheralManager(delegate: self, queue: .global(qos: .utility))
        centralManager = CBCentralManager(delegate: self, queue: .global(qos: .utility))
    }

    func stop() {
        started = false
        peripheralManager?.stopAdvertising()
        centralManager?.stopScan()
        connectedPeripherals.values.forEach { centralManager?.cancelPeripheralConnection($0) }
        connectedPeripherals.removeAll()
        writeChars.removeAll()
        advertising = false
    }

    @discardableResult
    func send(_ packet: Data) -> Bool {
        guard canSend else { return false }
        let mtu = 180
        let chunks = fragment(packet, mtu: mtu)
        var ok = false
        if let pm = peripheralManager, let ch = packetCharacteristic,
           !(ch.subscribedCentrals?.isEmpty ?? true) {
            for c in chunks {
                pm.updateValue(c, for: ch, onSubscribedCentrals: nil)
            }
            ok = true
        }
        for (id, ch) in writeChars {
            guard let p = connectedPeripherals[id] else { continue }
            for c in chunks {
                p.writeValue(c, for: ch, type: .withoutResponse)
            }
            ok = true
        }
        return ok
    }

    func fragment(_ packet: Data, mtu: Int) -> [Data] {
        let payload = max(1, mtu - Self.fragHeader)
        var out: [Data] = []
        var offset = 0
        while offset < packet.count {
            let n = min(payload, packet.count - offset)
            var chunk = Data(count: Self.fragHeader + n)
            chunk[0] = Self.fragMagic
            let total = packet.count
            chunk[1] = UInt8((total >> 8) & 0xff)
            chunk[2] = UInt8(total & 0xff)
            chunk[3] = UInt8((offset >> 8) & 0xff)
            chunk[4] = UInt8(offset & 0xff)
            chunk.replaceSubrange(Self.fragHeader..<(Self.fragHeader + n), with: packet.subdata(in: offset..<(offset + n)))
            out.append(chunk)
            offset += n
        }
        return out
    }

    private func ingestFragment(_ data: Data, from id: UUID) {
        guard data.count >= Self.fragHeader, data[0] == Self.fragMagic else {
            if data.count == SphinxLayer.wireLen { onPacket?(data) }
            return
        }
        let total = (Int(data[1]) << 8) | Int(data[2])
        let offset = (Int(data[3]) << 8) | Int(data[4])
        let piece = data.dropFirst(Self.fragHeader)
        if reassembly[id] == nil {
            reassembly[id] = (total, Data(count: total))
        }
        guard var slot = reassembly[id], slot.total == total, offset + piece.count <= total else { return }
        slot.buf.replaceSubrange(offset..<(offset + piece.count), with: piece)
        reassembly[id] = slot
        if offset + piece.count >= total {
            reassembly.removeValue(forKey: id)
            onPacket?(slot.buf)
        }
    }
}

extension BleBearer: CBPeripheralManagerDelegate {
    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard peripheral.state == .poweredOn, started else { return }
        let props: CBCharacteristicProperties = [.writeWithoutResponse, .write, .notify]
        let perms: CBAttributePermissions = [.writeable, .readable]
        let ch = CBMutableCharacteristic(type: Self.packetCharUUID, properties: props, value: nil, permissions: perms)
        packetCharacteristic = ch
        let service = CBMutableService(type: Self.serviceUUID, primary: true)
        service.characteristics = [ch]
        peripheral.removeAllServices()
        peripheral.add(service)
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        guard error == nil else { return }
        peripheral.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey: [Self.serviceUUID],
            CBAdvertisementDataLocalNameKey: "PrivacyMesh",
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
        central.scanForPeripherals(withServices: [Self.serviceUUID], options: [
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
        peripheral.discoverServices([Self.serviceUUID])
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        connectedPeripherals.removeValue(forKey: peripheral.identifier)
        writeChars.removeValue(forKey: peripheral.identifier)
        if started { central.connect(peripheral) }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        peripheral.services?.forEach { peripheral.discoverCharacteristics([Self.packetCharUUID], for: $0) }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        service.characteristics?.forEach { ch in
            if ch.uuid == Self.packetCharUUID {
                writeChars[peripheral.identifier] = ch
                peripheral.setNotifyValue(true, for: ch)
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        if let v = characteristic.value { ingestFragment(v, from: peripheral.identifier) }
    }
}
