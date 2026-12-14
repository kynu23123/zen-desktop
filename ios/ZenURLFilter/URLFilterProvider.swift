import CryptoKit
import Foundation
import NetworkExtension

@main
final class URLFilterProvider: NEURLFilterControlProvider {
    func start() async throws {
        _ = try loadPrefilter()
    }

    func stop(reason: NEProviderStopReason) async throws {}

    func fetchPrefilter(existingPrefilterTag: String?) async throws -> NEURLFilterPrefilter? {
        let (filter, tag) = try loadPrefilter()
        guard tag != existingPrefilterTag else { return nil }

        let file = FileManager.default.temporaryDirectory.appendingPathComponent("zen-\(tag).bloom")
        try filter.data.write(to: file, options: .atomic)
        return NEURLFilterPrefilter(
            data: .temporaryFilepath(file), tag: tag,
            bitCount: filter.bitCount, hashCount: filter.hashCount, murmurSeed: filter.murmurSeed
        )
    }

    private func loadPrefilter() throws -> (Prefilter, String) {
        guard let path = Bundle.main.url(forResource: "bloom_filter", withExtension: "plist", subdirectory: "FilterData") else {
            throw PrefilterError.missing
        }
        let raw = try Data(contentsOf: path, options: .mappedIfSafe)
        guard raw.count <= 16 * 1024 * 1024 else { throw PrefilterError.invalid }
        let filter = try PropertyListDecoder().decode(Prefilter.self, from: raw)
        guard filter.bitCount > 0, filter.bitCount <= filter.data.count * 8,
              filter.data.count == (filter.bitCount + 7) / 8,
              (1...64).contains(filter.hashCount), filter.itemCount > 0, filter.data.contains(where: { $0 != 0 }) else {
            throw PrefilterError.invalid
        }
        let tag = SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined()
        return (filter, tag)
    }

    private struct Prefilter: Decodable {
        let bitCount: Int
        let hashCount: Int
        let murmurSeed: UInt32
        let itemCount: Int
        let data: Data
    }

    private enum PrefilterError: Error { case missing, invalid }
}
