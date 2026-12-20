import Foundation

/// Complete vehicle model catalog ported from `VehicleModelCatalog.java` + `47DB` (Mz1 30) + `N9DF` (F90M).
enum VehicleModelCatalog {
    struct Match: Equatable {
        let code: String
        let displayName: String
    }

    private static let entries: [(code: String, name: String)] = [
        ("47DB", "Mz1 30"),
        ("2PDE", "MzMIX 2025"),
        ("2PDA", "MzMAX 2025"),
        ("0WDA", "MzMIX 2024"),
        ("2PDD", "Mz110"),
        ("2VDA", "MMAX110 Mk2"),
        ("2PDA", "MMAX2 110P"),
        ("1RDA", "MMAX2 110P"),
        ("1RDF", "MMAX2 110P EVA"),
        ("N4DE", "Dz110P"),
        ("N4DI", "Dz110P Mk2"),
        ("1PDB", "Kz110"),
        ("0KDK", "F2z110 MAX"),
        ("0MDA", "Cz90"),
        ("26DA", "Fz1 60"),
        ("36DC", "FZ330"),
        ("36DB", "Fz3 110"),
        ("3QDB", "Fz5 110"),
        ("4LDA", "Mz3 30"),
        ("4LDB", "Mz3 30闪骑"),
        ("2HDC", "N3 70c"),
        ("N9DF", "F90M")
    ]

    private static let grouped: [String: [String]] = {
        var map: [String: [String]] = [:]
        for item in entries {
            let code = item.code.uppercased()
            var list = map[code] ?? []
            if !list.contains(item.name) {
                list.append(item.name)
            }
            map[code] = list
        }
        return map
    }()

    static func find(_ advertisedSerial: String?) -> Match? {
        let serial = normalize(advertisedSerial)
        guard serial.count >= 4 else { return nil }
        let code = String(serial.prefix(4))
        guard let names = grouped[code], !names.isEmpty else { return nil }
        return Match(code: code, displayName: names.joined(separator: " / "))
    }

    static func displayName(_ advertisedSerial: String?) -> String? {
        find(advertisedSerial)?.displayName
    }

    static func scanLabel(_ advertisedSerial: String?) -> String? {
        guard let match = find(advertisedSerial) else { return nil }
        return "\(match.displayName) (\(match.code))"
    }

    static func isKnownSerial(_ advertisedSerial: String?) -> Bool {
        let serial = normalize(advertisedSerial)
        guard serial.count == 14 || serial.count == 15 else { return false }
        guard serial.allSatisfy({ ($0 >= "A" && $0 <= "Z") || ($0 >= "0" && $0 <= "9") }) else {
            return false
        }
        return grouped[String(serial.prefix(4))] != nil
    }

    static func isVehicleCandidate(_ advertisedName: String?) -> Bool {
        let name = normalize(advertisedName)
        guard !name.isEmpty, !name.hasPrefix("NBNAVI") else { return false }
        if isKnownSerial(name) {
            return true
        }
        if name.count == 14,
           name.hasPrefix("0W"),
           name.allSatisfy({ ($0 >= "A" && $0 <= "Z") || ($0 >= "0" && $0 <= "9") }) {
            return true
        }
        return false
    }

    static func isMz130Serial(_ serial: String?) -> Bool {
        normalize(serial).hasPrefix("47DB")
    }

    static func isF90mSerial(_ serial: String?) -> Bool {
        normalize(serial).hasPrefix("N9DF")
    }

    static func normalize(_ value: String?) -> String {
        (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
    }
}
