#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace peview {

enum class error_code {
    ok,
    file_too_small,
    bad_dos_header,
    bad_nt_headers,
    unsupported_optional_header,
    out_of_bounds,
    missing_directory,
};

constexpr std::string_view to_string(error_code code) noexcept
{
    switch (code) {
    case error_code::ok: return "ok";
    case error_code::file_too_small: return "file too small";
    case error_code::bad_dos_header: return "bad DOS header";
    case error_code::bad_nt_headers: return "bad NT headers";
    case error_code::unsupported_optional_header: return "unsupported optional header";
    case error_code::out_of_bounds: return "out of bounds";
    case error_code::missing_directory: return "missing data directory";
    }
    return "unknown error";
}

template <class T>
class expected {
public:
    expected(T value) : ok_(true), value_(std::move(value)) {}
    expected(error_code error) : ok_(false), error_(error) {}

    [[nodiscard]] explicit operator bool() const noexcept { return ok_; }
    [[nodiscard]] error_code error() const noexcept { return error_; }
    [[nodiscard]] const T& operator*() const noexcept { return value_; }
    [[nodiscard]] const T* operator->() const noexcept { return &value_; }

private:
    bool ok_ = false;
    T value_{};
    error_code error_ = error_code::ok;
};

struct section {
    std::string name;
    std::uint32_t rva = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t characteristics = 0;
};

struct export_symbol {
    std::string name;
    std::uint16_t ordinal = 0;
    std::uint32_t rva = 0;
    std::string forwarder;
};

struct import_symbol {
    std::string module;
    std::string name;
    std::uint16_t ordinal = 0;
    bool by_ordinal = false;
};

struct tls_info {
    std::uint32_t raw_data_start_rva = 0;
    std::uint32_t raw_data_end_rva = 0;
    std::uint32_t index_rva = 0;
    std::vector<std::uint64_t> callback_rvas;
};

class image {
public:
    explicit image(std::span<const std::byte> bytes) : bytes_(bytes) {}

    [[nodiscard]] expected<bool> parse()
    {
        if (bytes_.size() < sizeof(IMAGE_DOS_HEADER)) {
            return error_code::file_too_small;
        }

        dos_ = as<IMAGE_DOS_HEADER>(0);
        if (!dos_ || dos_->e_magic != IMAGE_DOS_SIGNATURE) {
            return error_code::bad_dos_header;
        }

        if (dos_->e_lfanew < 0) {
            return error_code::bad_nt_headers;
        }

        nt_offset_ = static_cast<std::size_t>(dos_->e_lfanew);
        if (!fits<IMAGE_NT_HEADERS64>(nt_offset_)) {
            return error_code::bad_nt_headers;
        }

        signature_ = as<DWORD>(nt_offset_);
        if (!signature_ || *signature_ != IMAGE_NT_SIGNATURE) {
            return error_code::bad_nt_headers;
        }

        file_header_ = as<IMAGE_FILE_HEADER>(nt_offset_ + sizeof(DWORD));
        const auto optional_offset = nt_offset_ + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
        if (!fits<WORD>(optional_offset)) {
            return error_code::bad_nt_headers;
        }

        const auto magic = *as<WORD>(optional_offset);
        is_64_ = magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        if (!is_64_ && magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            return error_code::unsupported_optional_header;
        }

        optional_offset_ = optional_offset;
        sections_offset_ = optional_offset + file_header_->SizeOfOptionalHeader;
        if (!fits<IMAGE_SECTION_HEADER>(sections_offset_, file_header_->NumberOfSections)) {
            return error_code::out_of_bounds;
        }

        sections_.clear();
        const auto* raw_sections = as<IMAGE_SECTION_HEADER>(sections_offset_);
        for (std::uint16_t i = 0; i < file_header_->NumberOfSections; ++i) {
            const auto& raw = raw_sections[i];
            const auto* name_first = reinterpret_cast<const char*>(raw.Name);
            const auto* name_last = std::find(name_first, name_first + IMAGE_SIZEOF_SHORT_NAME, '\0');

            sections_.push_back(section{
                std::string(name_first, name_last),
                raw.VirtualAddress,
                raw.Misc.VirtualSize,
                raw.PointerToRawData,
                raw.SizeOfRawData,
                raw.Characteristics,
            });
        }

        return true;
    }

    [[nodiscard]] bool is_64() const noexcept { return is_64_; }
    [[nodiscard]] std::span<const section> sections() const noexcept { return sections_; }
    [[nodiscard]] std::uint64_t image_base() const noexcept
    {
        if (is_64_) {
            const auto* optional = as<IMAGE_OPTIONAL_HEADER64>(optional_offset_);
            return optional ? optional->ImageBase : 0;
        }

        const auto* optional = as<IMAGE_OPTIONAL_HEADER32>(optional_offset_);
        return optional ? optional->ImageBase : 0;
    }

    [[nodiscard]] expected<std::vector<export_symbol>> exports() const
    {
        const auto dir = directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
        if (!dir || dir->VirtualAddress == 0 || dir->Size == 0) {
            return error_code::missing_directory;
        }

        const auto export_offset = rva_to_offset(dir->VirtualAddress);
        if (!export_offset || !fits<IMAGE_EXPORT_DIRECTORY>(*export_offset)) {
            return error_code::out_of_bounds;
        }

        const auto* export_dir = as<IMAGE_EXPORT_DIRECTORY>(*export_offset);
        const auto names_offset = rva_to_offset(export_dir->AddressOfNames);
        const auto ordinals_offset = rva_to_offset(export_dir->AddressOfNameOrdinals);
        const auto functions_offset = rva_to_offset(export_dir->AddressOfFunctions);
        if (!names_offset || !ordinals_offset || !functions_offset ||
            !fits<std::uint32_t>(*names_offset, export_dir->NumberOfNames) ||
            !fits<std::uint16_t>(*ordinals_offset, export_dir->NumberOfNames) ||
            !fits<std::uint32_t>(*functions_offset, export_dir->NumberOfFunctions)) {
            return error_code::out_of_bounds;
        }

        const auto* names = as<std::uint32_t>(*names_offset);
        const auto* ordinals = as<std::uint16_t>(*ordinals_offset);
        const auto* functions = as<std::uint32_t>(*functions_offset);

        std::vector<export_symbol> result;
        for (std::uint32_t i = 0; i < export_dir->NumberOfNames; ++i) {
            const auto name = string_from_rva(names[i]);
            if (!name) {
                return error_code::out_of_bounds;
            }

            const auto ordinal_index = ordinals[i];
            if (ordinal_index >= export_dir->NumberOfFunctions) {
                return error_code::out_of_bounds;
            }

            const auto rva = functions[ordinal_index];
            std::string forwarder;
            if (rva >= dir->VirtualAddress && rva < dir->VirtualAddress + dir->Size) {
                auto fwd = string_from_rva(rva);
                if (fwd) {
                    forwarder = *fwd;
                }
            }

            result.push_back(export_symbol{*name, static_cast<std::uint16_t>(export_dir->Base + ordinal_index), rva, forwarder});
        }

        return result;
    }

    [[nodiscard]] expected<std::vector<import_symbol>> imports() const
    {
        const auto dir = directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
        if (!dir || dir->VirtualAddress == 0 || dir->Size == 0) {
            return error_code::missing_directory;
        }

        auto desc_offset = rva_to_offset(dir->VirtualAddress);
        if (!desc_offset) {
            return error_code::out_of_bounds;
        }

        std::vector<import_symbol> result;
        for (;;) {
            if (!fits<IMAGE_IMPORT_DESCRIPTOR>(*desc_offset)) {
                return error_code::out_of_bounds;
            }

            const auto* desc = as<IMAGE_IMPORT_DESCRIPTOR>(*desc_offset);
            if (desc->OriginalFirstThunk == 0 && desc->FirstThunk == 0 && desc->Name == 0) {
                break;
            }

            const auto module = string_from_rva(desc->Name);
            if (!module) {
                return error_code::out_of_bounds;
            }

            const auto thunk_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            auto thunk_offset = rva_to_offset(thunk_rva);
            if (!thunk_offset) {
                return error_code::out_of_bounds;
            }

            for (;;) {
                if (is_64_) {
                    if (!fits<IMAGE_THUNK_DATA64>(*thunk_offset)) {
                        return error_code::out_of_bounds;
                    }
                    const auto thunk = as<IMAGE_THUNK_DATA64>(*thunk_offset)->u1.AddressOfData;
                    if (!thunk) {
                        break;
                    }
                    add_import64(result, *module, thunk);
                    *thunk_offset += sizeof(IMAGE_THUNK_DATA64);
                } else {
                    if (!fits<IMAGE_THUNK_DATA32>(*thunk_offset)) {
                        return error_code::out_of_bounds;
                    }
                    const auto thunk = as<IMAGE_THUNK_DATA32>(*thunk_offset)->u1.AddressOfData;
                    if (!thunk) {
                        break;
                    }
                    add_import32(result, *module, thunk);
                    *thunk_offset += sizeof(IMAGE_THUNK_DATA32);
                }
            }

            *desc_offset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }

        return result;
    }

    [[nodiscard]] expected<tls_info> tls() const
    {
        const auto dir = directory(IMAGE_DIRECTORY_ENTRY_TLS);
        if (!dir || dir->VirtualAddress == 0 || dir->Size == 0) {
            return error_code::missing_directory;
        }

        const auto tls_offset = rva_to_offset(dir->VirtualAddress);
        if (!tls_offset) {
            return error_code::out_of_bounds;
        }

        tls_info info;
        if (is_64_) {
            if (!fits<IMAGE_TLS_DIRECTORY64>(*tls_offset)) {
                return error_code::out_of_bounds;
            }

            const auto* tls_dir = as<IMAGE_TLS_DIRECTORY64>(*tls_offset);
            info.raw_data_start_rva = va_to_rva(tls_dir->StartAddressOfRawData).value_or(0);
            info.raw_data_end_rva = va_to_rva(tls_dir->EndAddressOfRawData).value_or(0);
            info.index_rva = va_to_rva(tls_dir->AddressOfIndex).value_or(0);
            return read_tls_callbacks<std::uint64_t>(tls_dir->AddressOfCallBacks, info);
        }

        if (!fits<IMAGE_TLS_DIRECTORY32>(*tls_offset)) {
            return error_code::out_of_bounds;
        }

        const auto* tls_dir = as<IMAGE_TLS_DIRECTORY32>(*tls_offset);
        info.raw_data_start_rva = va_to_rva(tls_dir->StartAddressOfRawData).value_or(0);
        info.raw_data_end_rva = va_to_rva(tls_dir->EndAddressOfRawData).value_or(0);
        info.index_rva = va_to_rva(tls_dir->AddressOfIndex).value_or(0);
        return read_tls_callbacks<std::uint32_t>(tls_dir->AddressOfCallBacks, info);
    }

private:
    template <class T>
    [[nodiscard]] bool fits(std::size_t offset, std::size_t count = 1) const noexcept
    {
        const auto bytes = sizeof(T) * count;
        return offset <= bytes_.size() && bytes <= bytes_.size() - offset;
    }

    template <class T>
    [[nodiscard]] const T* as(std::size_t offset) const noexcept
    {
        if (!fits<T>(offset)) {
            return nullptr;
        }
        return reinterpret_cast<const T*>(bytes_.data() + offset);
    }

    [[nodiscard]] const IMAGE_DATA_DIRECTORY* directory(std::size_t index) const noexcept
    {
        if (is_64_) {
            const auto* optional = as<IMAGE_OPTIONAL_HEADER64>(optional_offset_);
            return optional && index < optional->NumberOfRvaAndSizes ? &optional->DataDirectory[index] : nullptr;
        }

        const auto* optional = as<IMAGE_OPTIONAL_HEADER32>(optional_offset_);
        return optional && index < optional->NumberOfRvaAndSizes ? &optional->DataDirectory[index] : nullptr;
    }

    [[nodiscard]] std::optional<std::size_t> rva_to_offset(std::uint32_t rva) const noexcept
    {
        for (const auto& sec : sections_) {
            const auto size = std::max(sec.virtual_size, sec.raw_size);
            if (rva >= sec.rva && rva < sec.rva + size) {
                return sec.raw_offset + (rva - sec.rva);
            }
        }

        if (rva < sections_offset_) {
            return rva;
        }

        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint32_t> va_to_rva(std::uint64_t va) const noexcept
    {
        const auto base = image_base();
        if (!base || va < base || va - base > UINT32_MAX) {
            return std::nullopt;
        }
        return static_cast<std::uint32_t>(va - base);
    }

    template <class T>
    [[nodiscard]] expected<tls_info> read_tls_callbacks(std::uint64_t callbacks_va, tls_info info) const
    {
        if (!callbacks_va) {
            return info;
        }

        const auto callbacks_rva = va_to_rva(callbacks_va);
        if (!callbacks_rva) {
            return error_code::out_of_bounds;
        }

        auto callbacks_offset = rva_to_offset(*callbacks_rva);
        if (!callbacks_offset) {
            return error_code::out_of_bounds;
        }

        for (;;) {
            if (!fits<T>(*callbacks_offset)) {
                return error_code::out_of_bounds;
            }

            const auto callback_va = static_cast<std::uint64_t>(*as<T>(*callbacks_offset));
            if (!callback_va) {
                break;
            }

            const auto callback_rva = va_to_rva(callback_va);
            if (!callback_rva) {
                return error_code::out_of_bounds;
            }

            info.callback_rvas.push_back(*callback_rva);
            *callbacks_offset += sizeof(T);
        }

        return info;
    }

    [[nodiscard]] std::optional<std::string> string_from_rva(std::uint32_t rva) const
    {
        const auto offset = rva_to_offset(rva);
        if (!offset || *offset >= bytes_.size()) {
            return std::nullopt;
        }

        const auto* first = reinterpret_cast<const char*>(bytes_.data() + *offset);
        const auto* last = reinterpret_cast<const char*>(bytes_.data() + bytes_.size());
        const auto* zero = std::find(first, last, '\0');
        if (zero == last) {
            return std::nullopt;
        }

        return std::string(first, zero);
    }

    void add_import64(std::vector<import_symbol>& out, const std::string& module, std::uint64_t thunk) const
    {
        constexpr auto ordinal_flag = static_cast<std::uint64_t>(IMAGE_ORDINAL_FLAG64);
        if (thunk & ordinal_flag) {
            out.push_back(import_symbol{module, {}, static_cast<std::uint16_t>(thunk & 0xffff), true});
            return;
        }

        add_import_by_name(out, module, static_cast<std::uint32_t>(thunk));
    }

    void add_import32(std::vector<import_symbol>& out, const std::string& module, std::uint32_t thunk) const
    {
        if (thunk & IMAGE_ORDINAL_FLAG32) {
            out.push_back(import_symbol{module, {}, static_cast<std::uint16_t>(thunk & 0xffff), true});
            return;
        }

        add_import_by_name(out, module, thunk);
    }

    void add_import_by_name(std::vector<import_symbol>& out, const std::string& module, std::uint32_t rva) const
    {
        const auto offset = rva_to_offset(rva);
        if (!offset || !fits<IMAGE_IMPORT_BY_NAME>(*offset)) {
            return;
        }

        const auto* ibn = as<IMAGE_IMPORT_BY_NAME>(*offset);
        out.push_back(import_symbol{module, reinterpret_cast<const char*>(ibn->Name), ibn->Hint, false});
    }

    std::span<const std::byte> bytes_;
    const IMAGE_DOS_HEADER* dos_ = nullptr;
    const DWORD* signature_ = nullptr;
    const IMAGE_FILE_HEADER* file_header_ = nullptr;
    std::size_t nt_offset_ = 0;
    std::size_t optional_offset_ = 0;
    std::size_t sections_offset_ = 0;
    bool is_64_ = false;
    std::vector<section> sections_;
};

} // namespace peview
