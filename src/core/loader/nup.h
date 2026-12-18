// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <memory>
#include <string>
#include <vector>

#include "common/common_types.h"
#include "core/loader/loader.h"

namespace FileSys {
class NupArchive;
}

namespace Loader {

class AppLoader_DeconstructedRomDirectory;

/**
 * Loads a NUP container (.nup): a single-file package of unencrypted ExeFS/RomFS trees, see
 * https://github.com/a55uka/nup (SPEC.md, v1). The base package is overlaid with its update
 * packages (newest last) and the result is handed to the deconstructed ROM directory loader, so a
 * .nup boots exactly like an extracted dump. Add-on (DLC) packages are not mounted yet.
 */
class AppLoader_NUP final : public AppLoader {
public:
    explicit AppLoader_NUP(FileSys::VirtualFile file);
    ~AppLoader_NUP() override;

    static FileType IdentifyType(const FileSys::VirtualFile& nup_file);

    FileType GetFileType() const override {
        return IdentifyType(file);
    }

    LoadResult Load(Kernel::KProcess& process, Core::System& system) override;

    ResultStatus ReadRomFS(FileSys::VirtualFile& out_file) override;
    ResultStatus ReadIcon(std::vector<u8>& buffer) override;
    ResultStatus ReadProgramId(u64& out_program_id) override;
    ResultStatus ReadTitle(std::string& title) override;
    ResultStatus ReadControlData(FileSys::NACP& control) override;
    ResultStatus ReadDisplayVersion(std::string& version) override;
    bool IsRomFSUpdatable() const override;
    ResultStatus ReadNSOModules(Modules& modules) override;

private:
    /// Builds the merged ExeFS/RomFS tree and the inner loader on first use.
    AppLoader_DeconstructedRomDirectory* GetInner();

    std::shared_ptr<FileSys::NupArchive> archive;
    std::unique_ptr<AppLoader_DeconstructedRomDirectory> inner;
    FileSys::VirtualDir tree_root;
};

} // namespace Loader
