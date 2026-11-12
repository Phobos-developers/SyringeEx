#pragma once

#include <string>

// Matches Win32 search patterns against long filenames.
class FileNamePattern
{
public:
    explicit FileNamePattern(char const* pathPattern);

    bool Matches(char const* fileName) const;

private:
    std::wstring expression;
};
