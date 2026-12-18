// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

#include <algorithm>
#include <array>
#include <cstring>
#include <list>
#include <map>
#include <mutex>
#include <unordered_map>

#include <openssl/evp.h>

#include "common/logging.h"
#include "common/zstd_compression.h"
#include "core/file_sys/control_metadata.h"
#include "core/file_sys/romfs.h"
#include "core/file_sys/vfs/vfs.h"
#include "core/file_sys/vfs/vfs_vector.h"
#include "core/loader/deconstructed_rom_directory.h"
#include "core/loader/nup.h"

namespace FileSys {

namespace {

constexpr u32 NoDir = 0xFFFFFFFF;
constexpr std::size_t SuperblockSize = 0x80;
constexpr std::size_t PackageRecordSize = 0x40;
constexpr std::size_t DirRecordSize = 0x18;
constexpr std::size_t FileRecordSize = 0x50;
constexpr std::size_t TocHeaderSize = 0x30;
/// Upper bound on the TOC we are willing to read into memory.
constexpr u64 MaxTocSize = 512ULL << 20;
/// Budget for decompressed zstd extents kept around between reads.
constexpr std::size_t DecompressCacheBudget = 192ULL << 20;

enum class PackageKind : u8 { Base = 0, Update = 1, Addon = 2 };

template <typename T>
T ReadLE(const std::vector<u8>& buf, std::size_t offset) {
    T value{};
    std::memcpy(&value, buf.data() + offset, sizeof(T));
    return value;
}

bool Sha256(const u8* data, std::size_t size, std::array<u8, 32>& out) {
    unsigned int len = 0;
    return EVP_Digest(data, size, out.data(), &len, EVP_sha256(), nullptr) == 1 && len == 32;
}

} // namespace

/// Parsed NUP v1 container (superblock + TOC) plus extent access.
class NupArchive {
public:
    struct Package {
        u64 title_id;
        u32 root_dir;
        u32 exefs_dir;
        u32 romfs_dir;
        u32 version;
        u8 kind;
        u8 flags;
        u64 meta_offset;
        u32 meta_size;
    };
    struct Dir {
        std::string name;
        u32 first_child;
        u32 child_count;
    };
    struct File {
        std::string name;
        u64 size;
        u64 extent_offset;
        u64 extent_size;
        u8 codec;
    };

    static bool HasMagic(const VirtualFile& file) {
        if (file == nullptr || file->GetSize() < SuperblockSize) {
            return false;
        }
        std::array<u8, 4> magic{};
        return file->Read(magic.data(), magic.size(), 0) == magic.size() &&
               magic == std::array<u8, 4>{'N', 'U', 'P', 0x01};
    }

    static std::shared_ptr<NupArchive> Open(VirtualFile file) {
        auto archive = std::shared_ptr<NupArchive>(new NupArchive(std::move(file)));
        if (!archive->Parse()) {
            return nullptr;
        }
        return archive;
    }

    const std::vector<Package>& Packages() const {
        return packages;
    }
    const std::vector<Dir>& Dirs() const {
        return dirs;
    }
    const std::vector<File>& Files() const {
        return files;
    }
    u32 Child(u32 slot) const {
        return children[slot];
    }
    u64 DirCount() const {
        return dirs.size();
    }

    /// The application package whose metadata describes the title: base, else the first one.
    const Package& MainPackage() const {
        const auto it = std::find_if(packages.begin(), packages.end(), [](const Package& p) {
            return p.kind == static_cast<u8>(PackageKind::Base);
        });
        return it != packages.end() ? *it : packages.front();
    }

    /// Returns the payload of a meta TLV of a package, or an empty vector.
    std::vector<u8> ReadMeta(const Package& package, u16 type) const {
        if (package.meta_offset == 0 || package.meta_size == 0 ||
            package.meta_offset + package.meta_size > file_size) {
            return {};
        }
        std::vector<u8> block(package.meta_size);
        if (file->Read(block.data(), block.size(), package.meta_offset) != block.size()) {
            return {};
        }
        std::size_t offset = 0;
        while (offset + 8 <= block.size()) {
            const u16 tlv_type = ReadLE<u16>(block, offset);
            const u32 tlv_size = ReadLE<u32>(block, offset + 4);
            if (offset + 8 + tlv_size > block.size()) {
                break;
            }
            if (tlv_type == type) {
                return {block.begin() + offset + 8, block.begin() + offset + 8 + tlv_size};
            }
            offset += 8 + tlv_size;
        }
        return {};
    }

    std::size_t ReadFile(u32 index, u8* data, std::size_t length, std::size_t offset) const {
        const auto& entry = files[index];
        if (offset >= entry.size) {
            return 0;
        }
        length = static_cast<std::size_t>(std::min<u64>(length, entry.size - offset));
        if (entry.codec == 0) {
            return file->Read(data, length, entry.extent_offset + offset);
        }
        const auto decompressed = Decompress(index);
        if (decompressed == nullptr) {
            return 0;
        }
        std::memcpy(data, decompressed->data() + offset, length);
        return length;
    }

private:
    explicit NupArchive(VirtualFile file_) : file(std::move(file_)) {}

    bool Fail(const char* reason) {
        LOG_ERROR(Loader, "Invalid NUP container {}: {}", file->GetName(), reason);
        return false;
    }

    bool Parse() {
        file_size = file->GetSize();
        std::vector<u8> sb(SuperblockSize);
        if (file_size < SuperblockSize || file->Read(sb.data(), sb.size(), 0) != sb.size()) {
            return Fail("truncated superblock");
        }
        if (std::memcmp(sb.data(), "NUP\x01", 4) != 0) {
            return Fail("bad magic");
        }
        const u16 header_size = ReadLE<u16>(sb, 0x04);
        const u64 toc_offset = ReadLE<u64>(sb, 0x08);
        const u64 toc_size = ReadLE<u64>(sb, 0x10);
        std::array<u8, 32> toc_sha{};
        std::memcpy(toc_sha.data(), sb.data() + 0x18, toc_sha.size());
        const u64 blob_offset = ReadLE<u64>(sb, 0x38);
        const u64 declared_size = ReadLE<u64>(sb, 0x40);
        const u32 package_count = ReadLE<u32>(sb, 0x48);
        const u32 flags = ReadLE<u32>(sb, 0x4C);

        if (header_size < SuperblockSize || toc_offset != header_size || flags != 0 ||
            blob_offset % 16 != 0 || toc_size < TocHeaderSize || toc_size > MaxTocSize ||
            blob_offset < toc_offset + toc_size || declared_size != file_size ||
            package_count == 0) {
            return Fail("superblock validation failed");
        }

        std::vector<u8> toc(toc_size);
        if (file->Read(toc.data(), toc.size(), toc_offset) != toc.size()) {
            return Fail("truncated TOC");
        }
        std::array<u8, 32> digest{};
        if (!Sha256(toc.data(), toc.size(), digest) || digest != toc_sha) {
            return Fail("TOC hash mismatch");
        }

        if (std::memcmp(toc.data(), "TOC\x01", 4) != 0 || ReadLE<u32>(toc, 0x04) != package_count) {
            return Fail("bad TOC header");
        }
        const u64 dir_count = ReadLE<u64>(toc, 0x08);
        const u64 file_count = ReadLE<u64>(toc, 0x10);
        const u64 pool_offset = ReadLE<u64>(toc, 0x18);
        const u64 pool_size = ReadLE<u64>(toc, 0x20);

        const u64 records_end = TocHeaderSize + package_count * PackageRecordSize +
                                dir_count * DirRecordSize + file_count * FileRecordSize;
        if (dir_count > toc_size || file_count > toc_size || records_end > toc_size ||
            pool_offset > toc_size || pool_size > toc_size - pool_offset) {
            return Fail("TOC records out of bounds");
        }

        const auto read_name = [&](u32 off, u32 len, std::string& out) {
            if (static_cast<u64>(off) + len > pool_size || len == 0) {
                return false;
            }
            out.assign(reinterpret_cast<const char*>(toc.data() + pool_offset + off), len);
            return out != "." && out != ".." && out.find_first_of(std::string_view{"/\\\0", 3}) ==
                                                    std::string::npos;
        };

        std::size_t offset = TocHeaderSize;
        packages.reserve(package_count);
        for (u32 i = 0; i < package_count; ++i, offset += PackageRecordSize) {
            Package p{};
            p.title_id = ReadLE<u64>(toc, offset + 0x00);
            p.root_dir = ReadLE<u32>(toc, offset + 0x08);
            p.exefs_dir = ReadLE<u32>(toc, offset + 0x0C);
            p.romfs_dir = ReadLE<u32>(toc, offset + 0x10);
            p.version = ReadLE<u32>(toc, offset + 0x14);
            p.kind = toc[offset + 0x18];
            p.flags = toc[offset + 0x19];
            p.meta_offset = ReadLE<u64>(toc, offset + 0x20);
            p.meta_size = ReadLE<u32>(toc, offset + 0x28);
            if (p.kind >= 5 || p.root_dir >= dir_count ||
                (p.exefs_dir != NoDir && p.exefs_dir >= dir_count) ||
                (p.romfs_dir != NoDir && p.romfs_dir >= dir_count)) {
                return Fail("bad package record");
            }
            packages.push_back(p);
        }

        u64 slot_count = 0;
        dirs.reserve(dir_count);
        for (u64 i = 0; i < dir_count; ++i, offset += DirRecordSize) {
            Dir d{};
            const u32 name_off = ReadLE<u32>(toc, offset + 0x00);
            const u32 name_len = ReadLE<u32>(toc, offset + 0x04);
            d.first_child = ReadLE<u32>(toc, offset + 0x08);
            d.child_count = ReadLE<u32>(toc, offset + 0x0C);
            // Package roots may be unnamed; every other directory needs a valid name.
            if (name_len != 0 && !read_name(name_off, name_len, d.name)) {
                return Fail("bad directory name");
            }
            slot_count = std::max<u64>(slot_count, static_cast<u64>(d.first_child) + d.child_count);
            dirs.push_back(std::move(d));
        }

        files.reserve(file_count);
        for (u64 i = 0; i < file_count; ++i, offset += FileRecordSize) {
            File f{};
            const u32 name_off = ReadLE<u32>(toc, offset + 0x00);
            const u32 name_len = ReadLE<u32>(toc, offset + 0x04);
            f.size = ReadLE<u64>(toc, offset + 0x08);
            f.extent_offset = ReadLE<u64>(toc, offset + 0x10);
            f.extent_size = ReadLE<u64>(toc, offset + 0x18);
            f.codec = toc[offset + 0x40];
            if (!read_name(name_off, name_len, f.name)) {
                return Fail("bad file name");
            }
            if (f.codec > 1) {
                return Fail("unsupported codec");
            }
            if (f.size != 0) {
                if (f.extent_offset < blob_offset || f.extent_offset % 16 != 0 ||
                    f.extent_size > file_size - f.extent_offset ||
                    (f.codec == 0 && f.extent_size != f.size)) {
                    return Fail("file extent out of bounds");
                }
            }
            files.push_back(std::move(f));
        }

        if (offset + slot_count * 4 > toc_size) {
            return Fail("children array out of bounds");
        }
        children.resize(slot_count);
        std::memcpy(children.data(), toc.data() + offset, slot_count * 4);
        for (const u32 node : children) {
            if (node >= dir_count + file_count) {
                return Fail("bad child node id");
            }
        }
        return true;
    }

    std::shared_ptr<const std::vector<u8>> Decompress(u32 index) const {
        const auto& entry = files[index];
        {
            std::scoped_lock lock{cache_mutex};
            if (const auto it = cache.find(entry.extent_offset); it != cache.end()) {
                lru.splice(lru.begin(), lru, it->second.second);
                return it->second.first;
            }
        }

        std::vector<u8> compressed(entry.extent_size);
        if (file->Read(compressed.data(), compressed.size(), entry.extent_offset) !=
            compressed.size()) {
            LOG_ERROR(Loader, "NUP: short read of {}", entry.name);
            return nullptr;
        }
        auto out = std::make_shared<std::vector<u8>>(entry.size);
        if (Common::Compression::DecompressDataZSTD(compressed, *out) != entry.size) {
            LOG_ERROR(Loader, "NUP: zstd decompression failed for {}", entry.name);
            return nullptr;
        }

        std::scoped_lock lock{cache_mutex};
        if (const auto it = cache.find(entry.extent_offset); it != cache.end()) {
            return it->second.first;
        }
        lru.push_front(entry.extent_offset);
        cache.emplace(entry.extent_offset, std::make_pair(out, lru.begin()));
        cache_bytes += out->size();
        while (cache_bytes > DecompressCacheBudget && lru.size() > 1) {
            const auto victim = cache.find(lru.back());
            cache_bytes -= victim->second.first->size();
            cache.erase(victim);
            lru.pop_back();
        }
        return out;
    }

    VirtualFile file;
    u64 file_size{};
    std::vector<Package> packages;
    std::vector<Dir> dirs;
    std::vector<File> files;
    std::vector<u32> children;

    mutable std::mutex cache_mutex;
    mutable std::list<u64> lru;
    mutable std::unordered_map<u64, std::pair<std::shared_ptr<const std::vector<u8>>,
                                              std::list<u64>::iterator>>
        cache;
    mutable std::size_t cache_bytes{};
};

namespace {

/// Read-only file backed by one NUP file record.
class NupVfsFile final : public VfsFile {
public:
    NupVfsFile(std::shared_ptr<const NupArchive> archive_, u32 index_, std::weak_ptr<VfsDirectory> parent_)
        : archive(std::move(archive_)), index(index_), parent(std::move(parent_)) {}

    std::string GetName() const override {
        return archive->Files()[index].name;
    }
    std::size_t GetSize() const override {
        return static_cast<std::size_t>(archive->Files()[index].size);
    }
    bool Resize(std::size_t) override {
        return false;
    }
    VirtualDir GetContainingDirectory() const override {
        return parent.lock();
    }
    bool IsWritable() const override {
        return false;
    }
    bool IsReadable() const override {
        return true;
    }
    std::size_t Read(u8* data, std::size_t length, std::size_t offset) const override {
        return archive->ReadFile(index, data, length, offset);
    }
    std::size_t Write(const u8*, std::size_t, std::size_t) override {
        return 0;
    }
    bool Rename(std::string_view) override {
        return false;
    }

private:
    std::shared_ptr<const NupArchive> archive;
    u32 index;
    std::weak_ptr<VfsDirectory> parent;
};

/// Read-only directory of the merged tree. Parents are weak so the tree has no reference cycles.
class NupVfsDirectory final : public VfsDirectory {
public:
    NupVfsDirectory(std::string name_, std::weak_ptr<VfsDirectory> parent_)
        : name(std::move(name_)), parent(std::move(parent_)) {}

    std::vector<VirtualFile> GetFiles() const override {
        return files;
    }
    std::vector<VirtualDir> GetSubdirectories() const override {
        return subdirs;
    }
    bool IsWritable() const override {
        return false;
    }
    bool IsReadable() const override {
        return true;
    }
    std::string GetName() const override {
        return name;
    }
    VirtualDir GetParentDirectory() const override {
        return parent.lock();
    }
    VirtualDir CreateSubdirectory(std::string_view) override {
        return nullptr;
    }
    VirtualFile CreateFile(std::string_view) override {
        return nullptr;
    }
    bool DeleteSubdirectory(std::string_view) override {
        return false;
    }
    bool DeleteFile(std::string_view) override {
        return false;
    }
    bool Rename(std::string_view) override {
        return false;
    }

    std::vector<VirtualFile> files;
    std::vector<VirtualDir> subdirs;

private:
    std::string name;
    std::weak_ptr<VfsDirectory> parent;
};

/// Path-shadowing overlay of package subtrees, keyed by name (sorted, like the NUP children).
struct MergeNode {
    std::map<std::string, MergeNode, std::less<>> dirs;
    std::map<std::string, u32, std::less<>> files;
};

void MergeInto(const NupArchive& archive, MergeNode& node, u32 dir_index, int depth = 0) {
    if (depth > 64) {
        return;
    }
    const auto& dir = archive.Dirs()[dir_index];
    for (u32 slot = dir.first_child; slot < dir.first_child + dir.child_count; ++slot) {
        const u32 child = archive.Child(slot);
        if (child < archive.DirCount()) {
            MergeInto(archive, node.dirs[archive.Dirs()[child].name], child, depth + 1);
        } else {
            const u32 file_index = static_cast<u32>(child - archive.DirCount());
            node.files[archive.Files()[file_index].name] = file_index;
        }
    }
}

std::shared_ptr<NupVfsDirectory> Materialize(const std::shared_ptr<const NupArchive>& archive,
                                             const MergeNode& node, std::string name,
                                             std::weak_ptr<VfsDirectory> parent) {
    auto dir = std::make_shared<NupVfsDirectory>(std::move(name), std::move(parent));
    dir->files.reserve(node.files.size());
    for (const auto& [file_name, index] : node.files) {
        dir->files.push_back(std::make_shared<NupVfsFile>(archive, index, dir));
    }
    dir->subdirs.reserve(node.dirs.size());
    for (const auto& [dir_name, child] : node.dirs) {
        dir->subdirs.push_back(Materialize(archive, child, dir_name, dir));
    }
    return dir;
}

} // namespace

/**
 * Builds <root>/exefs and <root>/romfs for the application: the base package, then its updates
 * in ascending version. The ExeFS comes whole from the newest package that has one (an update
 * replaces every module); the RomFS is overlaid file by file, newer packages shadowing older ones.
 */
VirtualDir BuildNupApplicationTree(const std::shared_ptr<const NupArchive>& archive) {
    std::vector<const NupArchive::Package*> layers;
    for (const auto& package : archive->Packages()) {
        if (package.kind == static_cast<u8>(PackageKind::Base) ||
            package.kind == static_cast<u8>(PackageKind::Update)) {
            layers.push_back(&package);
        }
    }
    std::stable_sort(layers.begin(), layers.end(), [](const auto* a, const auto* b) {
        if (a->kind != b->kind) {
            return a->kind < b->kind; // base before updates
        }
        return a->version < b->version;
    });

    MergeNode root;
    const NupArchive::Package* exefs_source = nullptr;
    for (const auto* package : layers) {
        if (package->exefs_dir != NoDir) {
            exefs_source = package;
        }
        if (package->romfs_dir != NoDir) {
            MergeInto(*archive, root.dirs["romfs"], package->romfs_dir);
        }
    }
    if (exefs_source == nullptr) {
        LOG_ERROR(Loader, "NUP container has no ExeFS");
        return nullptr;
    }
    MergeInto(*archive, root.dirs["exefs"], exefs_source->exefs_dir);
    LOG_INFO(Loader, "NUP: {:016X} v{:#x}, {} layer(s), ExeFS from v{:#x}",
             archive->MainPackage().title_id, layers.back()->version, layers.size(),
             exefs_source->version);
    return Materialize(archive, root, "", {});
}

} // namespace FileSys

namespace Loader {

AppLoader_NUP::AppLoader_NUP(FileSys::VirtualFile file_)
    : AppLoader(std::move(file_)), archive(FileSys::NupArchive::Open(file)) {}

AppLoader_NUP::~AppLoader_NUP() = default;

FileType AppLoader_NUP::IdentifyType(const FileSys::VirtualFile& nup_file) {
    return FileSys::NupArchive::HasMagic(nup_file) ? FileType::NUP : FileType::Error;
}

AppLoader_DeconstructedRomDirectory* AppLoader_NUP::GetInner() {
    if (inner == nullptr && archive != nullptr) {
        tree_root = FileSys::BuildNupApplicationTree(archive);
        if (tree_root == nullptr) {
            return nullptr;
        }
        const auto exefs = tree_root->GetSubdirectory("exefs");
        const auto main = exefs != nullptr ? exefs->GetFile("main") : nullptr;
        if (main == nullptr) {
            LOG_ERROR(Loader, "NUP container has no exefs/main");
            return nullptr;
        }
        inner = std::make_unique<AppLoader_DeconstructedRomDirectory>(main);
    }
    return inner.get();
}

AppLoader::LoadResult AppLoader_NUP::Load(Kernel::KProcess& process, Core::System& system) {
    if (is_loaded) {
        return {ResultStatus::ErrorAlreadyLoaded, {}};
    }
    if (archive == nullptr) {
        return {ResultStatus::ErrorNullFile, {}};
    }
    auto* const loader = GetInner();
    if (loader == nullptr) {
        return {ResultStatus::ErrorNullFile, {}};
    }
    auto result = loader->Load(process, system);
    is_loaded = result.first == ResultStatus::Success;
    return result;
}

ResultStatus AppLoader_NUP::ReadRomFS(FileSys::VirtualFile& out_file) {
    auto* const loader = GetInner();
    return loader != nullptr ? loader->ReadRomFS(out_file) : ResultStatus::ErrorNoRomFS;
}

ResultStatus AppLoader_NUP::ReadIcon(std::vector<u8>& buffer) {
    if (archive == nullptr) {
        return ResultStatus::ErrorNoIcon;
    }
    auto icon = archive->ReadMeta(archive->MainPackage(), 0x0003);
    if (icon.empty()) {
        return ResultStatus::ErrorNoIcon;
    }
    buffer = std::move(icon);
    return ResultStatus::Success;
}

ResultStatus AppLoader_NUP::ReadProgramId(u64& out_program_id) {
    if (archive == nullptr) {
        return ResultStatus::ErrorNullFile;
    }
    out_program_id = archive->MainPackage().title_id;
    return ResultStatus::Success;
}

ResultStatus AppLoader_NUP::ReadTitle(std::string& title) {
    if (archive == nullptr) {
        return ResultStatus::ErrorNoControl;
    }
    if (FileSys::NACP nacp; ReadControlData(nacp) == ResultStatus::Success &&
                            !nacp.GetApplicationName().empty()) {
        title = nacp.GetApplicationName();
        return ResultStatus::Success;
    }
    const auto name = archive->ReadMeta(archive->MainPackage(), 0x0005);
    if (name.empty()) {
        return ResultStatus::ErrorNoControl;
    }
    title.assign(name.begin(), name.end());
    return ResultStatus::Success;
}

ResultStatus AppLoader_NUP::ReadControlData(FileSys::NACP& control) {
    if (archive == nullptr) {
        return ResultStatus::ErrorNoControl;
    }
    const auto nacp = archive->ReadMeta(archive->MainPackage(), 0x0002);
    if (nacp.size() < sizeof(FileSys::RawNACP)) {
        return ResultStatus::ErrorNoControl;
    }
    control = FileSys::NACP(std::make_shared<FileSys::VectorVfsFile>(nacp));
    return ResultStatus::Success;
}

ResultStatus AppLoader_NUP::ReadDisplayVersion(std::string& version) {
    if (archive == nullptr) {
        return ResultStatus::ErrorNoControl;
    }
    // The newest application layer's display version (an update's, when present).
    std::string best;
    u32 best_version = 0;
    for (const auto& package : archive->Packages()) {
        if (package.kind > 1 || (!best.empty() && package.version < best_version)) {
            continue;
        }
        if (const auto disp = archive->ReadMeta(package, 0x0004); !disp.empty()) {
            best.assign(disp.begin(), disp.end());
            best_version = package.version;
        }
    }
    if (best.empty()) {
        return ResultStatus::ErrorNoControl;
    }
    version = std::move(best);
    return ResultStatus::Success;
}

bool AppLoader_NUP::IsRomFSUpdatable() const {
    return false;
}

ResultStatus AppLoader_NUP::ReadNSOModules(Modules& modules) {
    return inner != nullptr ? inner->ReadNSOModules(modules) : ResultStatus::ErrorNotInitialized;
}

} // namespace Loader
