#include "FileNamePattern.h"

#include "Handle.h"
#include "Support.h"

#include <limits>
#include <string_view>

#include <winternl.h>

// The Windows SDK omits these ntdll declarations.
extern "C" NTSYSAPI BOOLEAN NTAPI RtlIsNameInExpression(
    PUNICODE_STRING Expression, PUNICODE_STRING Name, BOOLEAN IgnoreCase,
    PWCH UpcaseTable);
extern "C" NTSYSAPI NTSTATUS NTAPI RtlUpcaseUnicodeString(
    PUNICODE_STRING DestinationString, PCUNICODE_STRING SourceString,
    BOOLEAN AllocateDestinationString);

namespace
{
    std::wstring ToWide(char const* text)
    {
        // Match FindFirstFileA's code page.
        auto const count = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS,
            text, -1, nullptr, 0);
        if (!count)
        {
            throw_lasterror_or(ERROR_NO_UNICODE_TRANSLATION, text);
        }

        std::wstring result(count, L'\0');
        if (!MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, text, -1,
            result.data(), count))
        {
            throw_lasterror_or(ERROR_NO_UNICODE_TRANSLATION, text);
        }
        result.pop_back();
        return result;
    }

    UNICODE_STRING AsUnicodeString(std::wstring const& text)
    {
        constexpr auto MaxLength = std::numeric_limits<USHORT>::max();
        if (text.size() > MaxLength / sizeof(wchar_t))
        {
            throw_lasterror(ERROR_FILENAME_EXCED_RANGE, {});
        }
        auto const length = static_cast<USHORT>(text.size() * sizeof(wchar_t));
        return { length, length, const_cast<PWSTR>(text.data()) };
    }
}

FileNamePattern::FileNamePattern(char const* pathPattern)
{
    auto const path = ToWide(pathPattern);
    std::wstring_view pattern = path;
    auto const separator = pattern.find_last_of(L"\\/:");
    if (separator != std::wstring_view::npos)
    {
        pattern.remove_prefix(separator + 1);
    }

    // Normalize trailing dots/spaces except in extended paths.
    // A trailing '*.' selects extensionless names.
    bool extensionless = false;
    if (!path.starts_with(L"\\\\?\\"))
    {
        auto const endedInDot = pattern.ends_with(L'.');
        auto const last = pattern.find_last_not_of(L" .");
        pattern = pattern.substr(0, last == std::wstring_view::npos ? 0 : last + 1);
        extensionless = endedInDot && pattern.ends_with(L'*');
    }

    // Use FindFirstFile's DOS_STAR (<), DOS_QM (>), and DOS_DOT (") translation.
    expression.reserve(pattern.size());
    for (size_t i = 0; i < pattern.size(); ++i)
    {
        auto const ch = pattern[i];
        auto const next = i + 1 < pattern.size() ? pattern[i + 1] : L'\0';
        if (ch == L'*' && (next == L'.' || (extensionless && i + 1 == pattern.size())))
        {
            expression.push_back(L'<');
        }
        else if (ch == L'?')
        {
            expression.push_back(L'>');
        }
        else if (ch == L'.' && (next == L'*' || next == L'?'))
        {
            expression.push_back(L'"');
        }
        else
        {
            expression.push_back(ch);
        }
    }

    // IgnoreCase requires an uppercase expression.
    auto source = AsUnicodeString(expression);
    auto destination = source;
    if (RtlUpcaseUnicodeString(&destination, &source, FALSE) < 0)
    {
        throw_lasterror(ERROR_INVALID_NAME, pathPattern);
    }
}

bool FileNamePattern::Matches(char const* fileName) const
{
    auto const name = ToWide(fileName);
    auto patternString = AsUnicodeString(expression);
    auto nameString = AsUnicodeString(name);
    return RtlIsNameInExpression(&patternString, &nameString, TRUE, nullptr) != FALSE;
}
