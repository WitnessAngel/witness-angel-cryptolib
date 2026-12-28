/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* renameat2() and RENAME_NOREPLACE (glibc), renamex_np() and RENAME_EXCL (Apple): before any system header */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "wa_tool_common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <wchar.h>
#include <windows.h>

#include <shellapi.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#elif !defined(_WIN32)
#include <utf8proc.h>
#endif

#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 28))
#define WA_TOOL_HAS_RENAMEAT2 1
#else
#define WA_TOOL_HAS_RENAMEAT2 0
#endif

#if defined(_WIN32)
/* Code page of the paths given to the functions of this file, all going through the wide-character APIs: the ANSI
 * one, that of main()'s arguments, or UTF-8 once wa_tool_get_utf8_arguments() has replaced these arguments */
static UINT wa_tool_path_code_page = CP_ACP;

/* malloc()'d wide-character path; NULL on failure (invalid UTF-8 included) */
static wchar_t *wa_tool_convert_path_to_wide(const char *path)
{
    DWORD flags = wa_tool_path_code_page == CP_UTF8 ? MB_ERR_INVALID_CHARS : 0;
    int length = MultiByteToWideChar(wa_tool_path_code_page, flags, path, -1, NULL, 0);
    wchar_t *wide_path;
    if (length <= 0) {
        return NULL;
    }
    wide_path = (wchar_t *)malloc((size_t)length * sizeof(wchar_t));
    if (wide_path != NULL &&
        MultiByteToWideChar(wa_tool_path_code_page, flags, path, -1, wide_path, length) != length) {
        free(wide_path);
        wide_path = NULL;
    }
    return wide_path;
}
#endif

int wa_tool_get_utf8_arguments(int *argument_count, char ***arguments)
{
#if defined(_WIN32)
    int wide_count = 0;
    wchar_t **wide_arguments = CommandLineToArgvW(GetCommandLineW(), &wide_count);
    char **utf8_arguments = NULL;
    int index = 0;
    if (wide_arguments != NULL && wide_count > 0) {
        utf8_arguments = (char **)calloc((size_t)wide_count + 1u, sizeof(char *));
    }
    for (; utf8_arguments != NULL && index < wide_count; ++index) {
        /* Unpaired surrogates are refused: they would name another file once converted */
        int length =
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide_arguments[index], -1, NULL, 0, NULL, NULL);
        utf8_arguments[index] = length > 0 ? (char *)malloc((size_t)length) : NULL;
        if (utf8_arguments[index] == NULL ||
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide_arguments[index], -1, utf8_arguments[index],
                                length, NULL, NULL) != length) {
            break;
        }
    }
    if (wide_arguments != NULL) {
        (void)LocalFree(wide_arguments);
    }
    if (utf8_arguments == NULL || index < wide_count) {
        for (; utf8_arguments != NULL && index >= 0; --index) {
            free(utf8_arguments[index]);
        }
        free(utf8_arguments);
        return 0;
    }
    wa_tool_path_code_page = CP_UTF8;
    *argument_count = wide_count;
    *arguments = utf8_arguments;
    return 1;
#else
    (void)argument_count;
    (void)arguments;
    return 1;
#endif
}

FILE *wa_tool_open_input_file(const char *path)
{
#if defined(_WIN32)
    wchar_t *wide_path = wa_tool_convert_path_to_wide(path);
    FILE *file = wide_path != NULL ? _wfopen(wide_path, L"rb") : NULL;
    free(wide_path);
    return file;
#else
    return fopen(path, "rb");
#endif
}

const char *wa_tool_get_status_name(wa_status_t status)
{
    switch (status) {
    case WA_STATUS_OK: return "WA_STATUS_OK";
    case WA_STATUS_INVALID_ARGUMENT: return "WA_STATUS_INVALID_ARGUMENT";
    case WA_STATUS_UNSUPPORTED_FORMAT: return "WA_STATUS_UNSUPPORTED_FORMAT";
    case WA_STATUS_DECODING_ERROR: return "WA_STATUS_DECODING_ERROR";
    case WA_STATUS_INVALID_PROFILE: return "WA_STATUS_INVALID_PROFILE";
    case WA_STATUS_UNSUPPORTED_TYPE: return "WA_STATUS_UNSUPPORTED_TYPE";
    case WA_STATUS_UNSUPPORTED_FEATURE: return "WA_STATUS_UNSUPPORTED_FEATURE";
    case WA_STATUS_UNSUPPORTED_SIGNATURE: return "WA_STATUS_UNSUPPORTED_SIGNATURE";
    case WA_STATUS_UNSUPPORTED_ALGORITHM: return "WA_STATUS_UNSUPPORTED_ALGORITHM";
    case WA_STATUS_MISSING_PUBLIC_KEY: return "WA_STATUS_MISSING_PUBLIC_KEY";
    case WA_STATUS_KEY_CONSTRAINT_VIOLATION: return "WA_STATUS_KEY_CONSTRAINT_VIOLATION";
    case WA_STATUS_NESTING_TOO_DEEP: return "WA_STATUS_NESTING_TOO_DEEP";
    case WA_STATUS_OUT_OF_MEMORY: return "WA_STATUS_OUT_OF_MEMORY";
    case WA_STATUS_RANDOMNESS_FAILURE: return "WA_STATUS_RANDOMNESS_FAILURE";
    case WA_STATUS_CRYPTO_BACKEND_FAILURE: return "WA_STATUS_CRYPTO_BACKEND_FAILURE";
    case WA_STATUS_SINK_WRITE_FAILURE: return "WA_STATUS_SINK_WRITE_FAILURE";
    case WA_STATUS_WRONG_STATE: return "WA_STATUS_WRONG_STATE";
    case WA_STATUS_INTERNAL_ERROR: return "WA_STATUS_INTERNAL_ERROR";
    }
    return "WA_STATUS_<unknown>";
}

uint8_t *wa_tool_read_file(const char *path, size_t *length_out)
{
    int is_stdin = strcmp(path, "-") == 0;
    FILE *file;
    uint8_t *content = NULL;
    size_t length = 0;
    size_t capacity = 0;
    *length_out = 0;
#if defined(_WIN32)
    if (is_stdin) {
        (void)_setmode(_fileno(stdin), _O_BINARY);
    }
#endif
    file = is_stdin ? stdin : wa_tool_open_input_file(path);
    if (file == NULL) {
        return NULL;
    }
    for (;;) {
        size_t read_count;
        if (length == capacity) {
            size_t new_capacity = capacity == 0 ? 65536u : capacity * 2u;
            uint8_t *new_content = new_capacity > capacity ? (uint8_t *)realloc(content, new_capacity) : NULL;
            if (new_content == NULL) {
                free(content);
                content = NULL;
                break;
            }
            content = new_content;
            capacity = new_capacity;
        }
        read_count = fread(content + length, 1, capacity - length, file);
        length += read_count;
        if (read_count == 0) {
            if (ferror(file)) {
                free(content);
                content = NULL;
            }
            break;
        }
    }
    if (!is_stdin) {
        (void)fclose(file);
    }
    *length_out = content == NULL ? 0 : length;
    return content;
}

int wa_tool_file_exists(const char *path)
{
#if defined(_WIN32)
    struct _stat64 file_status;
    wchar_t *wide_path = wa_tool_convert_path_to_wide(path);
    int is_existing = wide_path != NULL && _wstat64(wide_path, &file_status) == 0;
    free(wide_path);
    return is_existing;
#else
    struct stat file_status;
    return stat(path, &file_status) == 0;
#endif
}

int wa_tool_path_is_taken(const char *path)
{
#if defined(_WIN32)
    wchar_t *wide_path = wa_tool_convert_path_to_wide(path);
    int is_taken = wide_path != NULL && GetFileAttributesW(wide_path) != INVALID_FILE_ATTRIBUTES;
    free(wide_path);
    return is_taken;
#else
    struct stat entry_status;
    return lstat(path, &entry_status) == 0;
#endif
}

int wa_tool_files_are_same(const char *path_a, const char *path_b)
{
#if defined(_WIN32)
    /* st_ino is always 0 on Windows: compare volume serial numbers and file indexes */
    BY_HANDLE_FILE_INFORMATION informations[2];
    const char *paths[2];
    int index;
    paths[0] = path_a;
    paths[1] = path_b;
    for (index = 0; index < 2; ++index) {
        BOOL is_read;
        wchar_t *wide_path = wa_tool_convert_path_to_wide(paths[index]);
        HANDLE handle = wide_path == NULL
                            ? INVALID_HANDLE_VALUE
                            : CreateFileW(wide_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        free(wide_path);
        if (handle == INVALID_HANDLE_VALUE) {
            return 0;
        }
        is_read = GetFileInformationByHandle(handle, &informations[index]);
        (void)CloseHandle(handle);
        if (!is_read) {
            return 0;
        }
    }
    return informations[0].dwVolumeSerialNumber == informations[1].dwVolumeSerialNumber &&
           informations[0].nFileIndexHigh == informations[1].nFileIndexHigh &&
           informations[0].nFileIndexLow == informations[1].nFileIndexLow;
#else
    struct stat status_a;
    struct stat status_b;
    return stat(path_a, &status_a) == 0 && stat(path_b, &status_b) == 0 && status_a.st_dev == status_b.st_dev &&
           status_a.st_ino == status_b.st_ino;
#endif
}

#define WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS 0644u

/* Like wa_tool_open_output_file(), with the permission bits of a created file (POSIX systems; the umask narrows
 * them) */
static FILE *wa_tool_open_output_file_with_permissions(const char *path, int force, unsigned int permissions);

/* Exclusive creation of a new file next to `path`, named "<path>.<3-letter kind>-NNN", the first number whose
 * creation does not fail because the name exists, whatever it names (a symbolic link to nothing or a directory
 * included, which is left as it is); its malloc()'d name goes to `*sibling_path_out`. NULL on failure, any other
 * error of the creation stopping the search (a directory which is not writable). On Windows, the creation over a
 * directory fails with access denied, not with "file exists": wa_tool_open_output_file_with_permissions() then gives
 * EEXIST when the name exists, its attributes being readable. */
static FILE *wa_tool_open_new_sibling_file(const char *path, const char *kind, unsigned int permissions,
                                           char **sibling_path_out)
{
    size_t sibling_path_size = strlen(path) + sizeof(".kkk-000");
    char *sibling_path = (char *)malloc(sibling_path_size);
    unsigned int attempt;
    *sibling_path_out = NULL;
    if (sibling_path == NULL) {
        return NULL;
    }
    for (attempt = 0; attempt < 1000u; ++attempt) {
        FILE *file;
        (void)snprintf(sibling_path, sibling_path_size, "%s.%.3s-%03u", path, kind, attempt);
        errno = 0;
        file = wa_tool_open_output_file_with_permissions(sibling_path, 0, permissions);
        if (file != NULL) {
            *sibling_path_out = sibling_path;
            return file;
        }
        if (errno != EEXIST) {
            break; /* Not a name clash: the directory is not writable */
        }
    }
    free(sibling_path);
    return NULL;
}

#if !defined(_WIN32)
/* The file which replaces an existing regular file keeps its permissions (not its owner): a private file must not
 * become readable by others. It is created with them at most, the umask narrowing them, then given exactly them. A
 * symbolic link is not followed: the renaming replaces the link itself by a regular file, which gets the default
 * permissions rather than those of the link's target. 1 if `final_path` is such a file, its permission bits going to
 * `*permissions_out`; else 0, with the default permissions. */
static int wa_tool_get_permissions_of_replaced_file(const char *final_path, unsigned int *permissions_out)
{
    struct stat final_status;
    int is_replacing = lstat(final_path, &final_status) == 0 && S_ISREG(final_status.st_mode);
    *permissions_out = is_replacing ? (unsigned int)final_status.st_mode & 0777u : WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS;
    return is_replacing;
}

/* Give a file created for replacing a regular file exactly its permission bits; on failure, the file is closed and
 * deleted, and NULL returned */
static FILE *wa_tool_apply_permissions_of_replaced_file(FILE *file, const char *path, unsigned int permissions)
{
    if (file != NULL && fchmod(fileno(file), (mode_t)permissions) != 0) {
        (void)fclose(file);
        (void)remove(path);
        return NULL;
    }
    return file;
}
#endif

FILE *wa_tool_open_temporary_output_file(const char *final_path, int is_forced, char **temporary_path_out)
{
#if defined(_WIN32)
    (void)is_forced;
    return wa_tool_open_new_sibling_file(final_path, "tmp", WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS, temporary_path_out);
#else
    unsigned int permissions = WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS;
    /* Without --force, nothing is replaced: a file appearing at `final_path` is refused by the renaming */
    int is_replacing = is_forced && wa_tool_get_permissions_of_replaced_file(final_path, &permissions);
    FILE *file = wa_tool_open_new_sibling_file(final_path, "tmp", permissions, temporary_path_out);
    if (file != NULL && is_replacing) {
        file = wa_tool_apply_permissions_of_replaced_file(file, *temporary_path_out, permissions);
        if (file == NULL) {
            free(*temporary_path_out);
            *temporary_path_out = NULL;
        }
    }
    return file;
#endif
}

FILE *wa_tool_create_flightbox_temporary_file(const char *temporary_path, const char *final_path, int force)
{
    unsigned int permissions = WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS;
    int is_replacing = 0;
    FILE *file;
    if (force) {
        /* A leftover: deleting a symbolic link deletes the link itself, not its target */
        (void)wa_tool_remove_file(temporary_path);
#if !defined(_WIN32)
        is_replacing = wa_tool_get_permissions_of_replaced_file(final_path, &permissions);
#endif
    }
    (void)final_path;
    file = wa_tool_open_output_file_with_permissions(temporary_path, 0, permissions);
#if !defined(_WIN32)
    if (is_replacing) {
        file = wa_tool_apply_permissions_of_replaced_file(file, temporary_path, permissions);
    }
#else
    (void)is_replacing;
#endif
    return file;
}

int wa_tool_rename_without_replacing(const char *source_path, const char *destination_path)
{
#if defined(_WIN32)
    wchar_t *wide_source_path = wa_tool_convert_path_to_wide(source_path);
    wchar_t *wide_destination_path = wa_tool_convert_path_to_wide(destination_path);
    BOOL is_moved = wide_source_path != NULL && wide_destination_path != NULL &&
                    MoveFileExW(wide_source_path, wide_destination_path, MOVEFILE_WRITE_THROUGH);
    DWORD error = is_moved ? ERROR_SUCCESS : GetLastError();
    free(wide_source_path);
    free(wide_destination_path);
    if (is_moved) {
        return 0;
    }
    return error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS ? 1 : -1;
#else
    struct stat destination_status;
#if WA_TOOL_HAS_RENAMEAT2
    if (renameat2(AT_FDCWD, source_path, AT_FDCWD, destination_path, RENAME_NOREPLACE) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        return 1;
    }
    if (errno != EINVAL && errno != ENOSYS && errno != ENOTSUP && errno != EOPNOTSUPP) {
        return -1;
    }
#elif defined(__APPLE__)
    if (renamex_np(source_path, destination_path, RENAME_EXCL) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        return 1;
    }
    if (errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP) {
        return -1;
    }
#endif
    /* No atomic call for this file system: a hard link fails on an existing destination */
    if (link(source_path, destination_path) == 0) {
        (void)unlink(source_path);
        return 0;
    }
    if (errno == EEXIST) {
        return 1;
    }
    if (errno != EPERM && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) {
        return -1;
    }
    /* Nor hard links: check, then rename */
    if (lstat(destination_path, &destination_status) == 0) {
        return 1;
    }
    return rename(source_path, destination_path) == 0 ? 0 : -1;
#endif
}

int wa_tool_replace_file(const char *source_path, const char *destination_path)
{
#if defined(_WIN32)
    wchar_t *wide_source_path = wa_tool_convert_path_to_wide(source_path);
    wchar_t *wide_destination_path = wa_tool_convert_path_to_wide(destination_path);
    BOOL is_moved = wide_source_path != NULL && wide_destination_path != NULL &&
                    MoveFileExW(wide_source_path, wide_destination_path,
                                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    free(wide_source_path);
    free(wide_destination_path);
    return is_moved ? 0 : -1;
#else
    return rename(source_path, destination_path) == 0 ? 0 : -1;
#endif
}

char *wa_tool_move_file_aside(const char *path)
{
    /* The name is reserved by an empty file, which the renaming replaces */
    char *backup_path = NULL;
    FILE *reserving_file =
        wa_tool_open_new_sibling_file(path, "old", WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS, &backup_path);
    if (reserving_file == NULL) {
        return NULL;
    }
    (void)fclose(reserving_file);
    if (wa_tool_replace_file(path, backup_path) != 0) {
        (void)wa_tool_remove_file(backup_path);
        free(backup_path);
        return NULL;
    }
    return backup_path;
}

int wa_tool_file_is_read_only(const char *path)
{
#if defined(_WIN32)
    wchar_t *wide_path = wa_tool_convert_path_to_wide(path);
    DWORD attributes = wide_path != NULL ? GetFileAttributesW(wide_path) : INVALID_FILE_ATTRIBUTES;
    free(wide_path);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attributes & FILE_ATTRIBUTE_READONLY) != 0;
#else
    (void)path; /* Replacing or deleting a file only needs a writable directory */
    return 0;
#endif
}

int wa_tool_remove_file(const char *path)
{
#if defined(_WIN32)
    wchar_t *wide_path = wa_tool_convert_path_to_wide(path);
    int result = wide_path != NULL && _wremove(wide_path) == 0 ? 0 : -1;
    free(wide_path);
    return result;
#else
    return remove(path) == 0 ? 0 : -1;
#endif
}

int wa_tool_sync_file(FILE *file)
{
    if (fflush(file) != 0) {
        return -1;
    }
#if defined(_WIN32)
    return _commit(_fileno(file)) == 0 ? 0 : -1;
#else
    return fsync(fileno(file)) == 0 ? 0 : -1;
#endif
}

int wa_tool_sync_directory_of_file(const char *path)
{
#if defined(_WIN32)
    (void)path; /* Directories cannot be flushed: files are, and renames are written through */
    return 0;
#else
    const char *separator = strrchr(path, '/');
    size_t length = separator == NULL || separator == path ? 1u : (size_t)(separator - path);
    char *directory_path = (char *)malloc(length + 1u);
    int file_descriptor;
    int open_error;
    int result;
    if (directory_path == NULL) {
        return -1;
    }
    memcpy(directory_path, separator == NULL ? "." : path, length);
    directory_path[length] = '\0';
    file_descriptor = open(directory_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    open_error = errno;
    free(directory_path);
    if (file_descriptor < 0) {
        /* EACCES, EPERM: a directory which cannot be read (a 0300 drop box), so cannot be synchronized by this
         * process either, having nothing to synchronize like EINVAL below */
        return open_error == EACCES || open_error == EPERM ? 0 : -1;
    }
    /* EINVAL: a file system whose directories cannot be synchronized, having nothing to synchronize */
    result = fsync(file_descriptor) == 0 || errno == EINVAL ? 0 : -1;
    (void)close(file_descriptor);
    return result;
#endif
}

FILE *wa_tool_open_output_file(const char *path, int force)
{
    return wa_tool_open_output_file_with_permissions(path, force, WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS);
}

static FILE *wa_tool_open_output_file_with_permissions(const char *path, int force, unsigned int permissions)
{
#if defined(_WIN32)
    wchar_t *wide_path = wa_tool_convert_path_to_wide(path);
    int file_descriptor = -1;
    FILE *file;
    (void)permissions;
    if (wide_path != NULL && force) {
        int open_error;
        file_descriptor = _wopen(wide_path, _O_WRONLY | _O_CREAT | _O_BINARY | _O_TRUNC, _S_IREAD | _S_IWRITE);
        open_error = errno;
        free(wide_path);
        errno = open_error;
    } else if (wide_path != NULL) {
        /* An exclusive creation must not follow a symbolic link to nothing, which _wopen(_O_EXCL) does on Windows,
         * creating the target of the link: with FILE_FLAG_OPEN_REPARSE_POINT, a link at `path` is an existing name,
         * as with O_EXCL on POSIX systems. The sharing modes are those of _wopen(). */
        HANDLE handle = CreateFileW(wide_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        DWORD error = handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        /* The creation over a directory, or over a file pending deletion, fails with ERROR_ACCESS_DENIED, as in a
         * directory where files cannot be created: the name exists when its attributes can be read, and
         * GetFileAttributesW() does not follow a final symbolic link either */
        int is_existing_name = error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS ||
                               (error == ERROR_ACCESS_DENIED &&
                                GetFileAttributesW(wide_path) != INVALID_FILE_ATTRIBUTES);
        free(wide_path);
        if (handle != INVALID_HANDLE_VALUE) {
            file_descriptor = _open_osfhandle((intptr_t)handle, _O_WRONLY | _O_BINARY);
            if (file_descriptor < 0) {
                (void)CloseHandle(handle);
                errno = ENOMEM;
            }
        } else {
            /* EEXIST for an existing name, which wa_tool_open_new_sibling_file() reads */
            errno = is_existing_name ? EEXIST : error == ERROR_ACCESS_DENIED ? EACCES : ENOENT;
        }
    }
    if (file_descriptor < 0) {
        return NULL;
    }
    file = _fdopen(file_descriptor, "wb");
    if (file == NULL) {
        (void)_close(file_descriptor);
    }
    return file;
#else
    int file_descriptor =
        open(path, O_WRONLY | O_CREAT | O_CLOEXEC | (force ? O_TRUNC : O_EXCL), (mode_t)permissions);
    FILE *file;
    if (file_descriptor < 0) {
        return NULL;
    }
    file = fdopen(file_descriptor, "wb");
    if (file == NULL) {
        (void)close(file_descriptor);
    }
    return file;
#endif
}

static wa_status_t wa_tool_write_to_file(void *sink_context, const uint8_t *bytes, size_t length)
{
    if (length == 0) {
        return WA_STATUS_OK;
    }
    return fwrite(bytes, 1, length, (FILE *)sink_context) == length ? WA_STATUS_OK : WA_STATUS_SINK_WRITE_FAILURE;
}

wa_output_sink_t wa_tool_get_file_sink(FILE *file)
{
    wa_output_sink_t sink;
    sink.write = wa_tool_write_to_file;
    sink.sink_context = file;
    return sink;
}

static int wa_tool_ends_with_ignoring_case(const char *text, size_t text_length, const char *suffix)
{
    size_t suffix_length = strlen(suffix);
    size_t index;
    if (text_length < suffix_length) {
        return 0;
    }
    for (index = 0; index < suffix_length; ++index) {
        char character = text[text_length - suffix_length + index];
        if (character >= 'A' && character <= 'Z') {
            character = (char)(character - 'A' + 'a');
        }
        if (character != suffix[index]) {
            return 0;
        }
    }
    return 1;
}

/* `basename` without a trailing typed suffix (in any letter case), followed by `suffix`; malloc()'d, NULL on
 * failure or when nothing is left to name the file */
static char *wa_tool_build_output_path(const char *basename, const char *suffix)
{
    static const char *const typed_suffixes[] = {".crypt.json", ".crypt.cbor", ".crypt", WA_FLIGHTBOX_FILE_SUFFIX};
    size_t basename_length = strlen(basename);
    size_t suffix_index;
    char *path;
    for (suffix_index = 0; suffix_index < sizeof(typed_suffixes) / sizeof(typed_suffixes[0]); ++suffix_index) {
        if (wa_tool_ends_with_ignoring_case(basename, basename_length, typed_suffixes[suffix_index])) {
            basename_length -= strlen(typed_suffixes[suffix_index]);
            break;
        }
    }
    if (basename_length == 0 || basename[basename_length - 1] == '/' || basename[basename_length - 1] == '\\') {
        return NULL; /* Nothing left to name the file */
    }
#ifdef _WIN32
    {
        /* A colon in the file name would name an NTFS alternate data stream ("name:stream"), invisible to directory
         * listings, or a path relative to the current directory of a drive ("C:clip"); one in the directory part is
         * left to the system */
        size_t index = basename_length;
        while (index > 0 && basename[index - 1] != '/' && basename[index - 1] != '\\') {
            if (basename[--index] == ':') {
                return NULL;
            }
        }
    }
#endif
    path = (char *)malloc(basename_length + strlen(suffix) + 1u);
    if (path == NULL) {
        return NULL;
    }
    memcpy(path, basename, basename_length);
    strcpy(path + basename_length, suffix);
    return path;
}

char *wa_tool_build_cryptainer_path(const char *basename, wa_document_format_t document_format)
{
    const char *suffix = wa_document_format_get_cryptainer_suffix(document_format);
    return suffix == NULL ? NULL : wa_tool_build_output_path(basename, suffix);
}

char *wa_tool_build_flightbox_path(const char *basename)
{
    return wa_tool_build_output_path(basename, WA_FLIGHTBOX_FILE_SUFFIX);
}

char *wa_tool_append_suffix(const char *path, const char *suffix)
{
    char *suffixed_path = (char *)malloc(strlen(path) + strlen(suffix) + 1u);
    if (suffixed_path != NULL) {
        strcpy(suffixed_path, path);
        strcat(suffixed_path, suffix);
    }
    return suffixed_path;
}

char *wa_tool_build_payload_path(const char *cryptainer_path)
{
    return wa_tool_append_suffix(cryptainer_path, WA_OFFLOADED_PAYLOAD_SUFFIX);
}

int wa_tool_equals_ignoring_case(const char *text, const char *lowercase_word)
{
    size_t length = strlen(text);
    return length == strlen(lowercase_word) && wa_tool_ends_with_ignoring_case(text, length, lowercase_word);
}

static char *wa_tool_copy_text(const char *text)
{
    size_t size = strlen(text) + 1u;
    char *copy = (char *)malloc(size);
    if (copy != NULL) {
        memcpy(copy, text, size);
    }
    return copy;
}

/* NFC of a non-ASCII UTF-8 name, malloc()'d; NULL if the name is not valid UTF-8, if the normalizer refuses it, or
 * when out of memory (told apart by *is_out_of_memory) */
static char *wa_tool_normalize_to_nfc(const char *name, int *is_out_of_memory)
{
#if defined(_WIN32)
    enum { WA_TOOL_MAXIMUM_NORMALIZATION_ATTEMPTS = 10 };
    wchar_t *wide_name = NULL;
    wchar_t *normalized_wide_name = NULL;
    char *normalized_name = NULL;
    int wide_length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, NULL, 0);
    int normalized_length;
    int attempt;
    *is_out_of_memory = 0;
    if (wide_length <= 0) {
        return NULL; /* Invalid UTF-8 */
    }
    wide_name = (wchar_t *)malloc((size_t)wide_length * sizeof(wchar_t));
    if (wide_name == NULL) {
        *is_out_of_memory = 1;
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, wide_name, wide_length) != wide_length) {
        free(wide_name);
        return NULL;
    }
    /* The estimate may be too small: a negative result with ERROR_INSUFFICIENT_BUFFER gives a new one */
    normalized_length = NormalizeString(NormalizationC, wide_name, -1, NULL, 0);
    for (attempt = 0; attempt < WA_TOOL_MAXIMUM_NORMALIZATION_ATTEMPTS && normalized_length > 0; ++attempt) {
        free(normalized_wide_name);
        normalized_wide_name = (wchar_t *)malloc((size_t)normalized_length * sizeof(wchar_t));
        if (normalized_wide_name == NULL) {
            *is_out_of_memory = 1;
            break;
        }
        normalized_length = NormalizeString(NormalizationC, wide_name, -1, normalized_wide_name, normalized_length);
        if (normalized_length > 0) {
            break; /* Null-terminated, the terminator being counted */
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            break; /* E.g. ERROR_NO_UNICODE_TRANSLATION */
        }
        normalized_length = -normalized_length;
    }
    if (normalized_wide_name != NULL && normalized_length > 0) {
        int length =
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, normalized_wide_name, -1, NULL, 0, NULL, NULL);
        normalized_name = length > 0 ? (char *)malloc((size_t)length) : NULL;
        if (length > 0 && normalized_name == NULL) {
            *is_out_of_memory = 1;
        } else if (normalized_name != NULL &&
                   WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, normalized_wide_name, -1, normalized_name,
                                       length, NULL, NULL) != length) {
            free(normalized_name);
            normalized_name = NULL;
        }
    }
    free(normalized_wide_name);
    free(wide_name);
    return normalized_name;
#elif defined(__APPLE__)
    CFStringRef string;
    CFMutableStringRef mutable_string;
    char *normalized_name = NULL;
    *is_out_of_memory = 0;
    string = CFStringCreateWithBytes(kCFAllocatorDefault, (const UInt8 *)name, (CFIndex)strlen(name),
                                     kCFStringEncodingUTF8, false);
    if (string == NULL) {
        return NULL; /* Invalid UTF-8 */
    }
    mutable_string = CFStringCreateMutableCopy(kCFAllocatorDefault, 0, string);
    CFRelease(string);
    if (mutable_string == NULL) {
        *is_out_of_memory = 1;
        return NULL;
    }
    CFStringNormalize(mutable_string, kCFStringNormalizationFormC);
    {
        CFIndex size =
            CFStringGetMaximumSizeForEncoding(CFStringGetLength(mutable_string), kCFStringEncodingUTF8) + 1;
        normalized_name = size > 0 ? (char *)malloc((size_t)size) : NULL;
        if (normalized_name == NULL) {
            *is_out_of_memory = 1;
        } else if (!CFStringGetCString(mutable_string, normalized_name, size, kCFStringEncodingUTF8)) {
            free(normalized_name);
            normalized_name = NULL;
        }
    }
    CFRelease(mutable_string);
    return normalized_name;
#else
    utf8proc_uint8_t *normalized_name = NULL;
    utf8proc_ssize_t result = utf8proc_map((const utf8proc_uint8_t *)name, 0, &normalized_name,
                                           (utf8proc_option_t)(UTF8PROC_NULLTERM | UTF8PROC_STABLE | UTF8PROC_COMPOSE));
    *is_out_of_memory = result == UTF8PROC_ERROR_NOMEM;
    if (result < 0) {
        return NULL; /* E.g. UTF8PROC_ERROR_INVALIDUTF8, surrogates included */
    }
    return (char *)normalized_name; /* malloc()'d by utf8proc */
#endif
}

char *wa_tool_get_nfc_name(const char *name)
{
    const unsigned char *character;
    char *normalized_name;
    int is_out_of_memory = 0;
    for (character = (const unsigned char *)name; *character != 0 && *character < 0x80u; ++character) {
    }
    if (*character == 0) {
        return wa_tool_copy_text(name); /* ASCII names are in NFC */
    }
    normalized_name = wa_tool_normalize_to_nfc(name, &is_out_of_memory);
    if (normalized_name != NULL || is_out_of_memory) {
        return normalized_name;
    }
    return wa_tool_copy_text(name); /* Not valid UTF-8: used as given */
}

char *wa_tool_get_path_with_nfc_name(const char *path)
{
    size_t directory_length = 0;
    size_t index;
    char *normalized_name;
    char *normalized_path;
    for (index = 0; path[index] != 0; ++index) {
#if defined(_WIN32)
        if (path[index] == '/' || path[index] == '\\') {
#else
        if (path[index] == '/') {
#endif
            directory_length = index + 1u;
        }
    }
    normalized_name = wa_tool_get_nfc_name(path + directory_length);
    if (normalized_name == NULL) {
        return NULL;
    }
    normalized_path = (char *)malloc(directory_length + strlen(normalized_name) + 1u);
    if (normalized_path != NULL) {
        memcpy(normalized_path, path, directory_length);
        strcpy(normalized_path + directory_length, normalized_name);
    }
    free(normalized_name);
    return normalized_path;
}

int wa_tool_parse_document_format(const char *name, wa_document_format_t *format_out)
{
    if (wa_tool_equals_ignoring_case(name, "json")) {
        *format_out = WA_DOCUMENT_FORMAT_JSON;
        return 1;
    }
    if (wa_tool_equals_ignoring_case(name, "cbor")) {
        *format_out = WA_DOCUMENT_FORMAT_CBOR;
        return 1;
    }
    return 0;
}

static int wa_tool_get_hex_digit_value(char character)
{
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    return -1;
}

uint8_t *wa_tool_decode_hex(const char *hex, size_t *length_out)
{
    size_t hex_length = strlen(hex);
    uint8_t *bytes;
    size_t index;
    *length_out = 0;
    if (hex_length % 2u != 0) {
        return NULL;
    }
    bytes = (uint8_t *)malloc(hex_length / 2u + 1u);
    if (bytes == NULL) {
        return NULL;
    }
    for (index = 0; index < hex_length / 2u; ++index) {
        int high = wa_tool_get_hex_digit_value(hex[2u * index]);
        int low = wa_tool_get_hex_digit_value(hex[2u * index + 1u]);
        if (high < 0 || low < 0) {
            free(bytes);
            return NULL;
        }
        bytes[index] = (uint8_t)((high << 4) | low);
    }
    *length_out = hex_length / 2u;
    return bytes;
}

void wa_tool_print_hex(FILE *stream, const uint8_t *bytes, size_t length)
{
    size_t index;
    for (index = 0; index < length; ++index) {
        fprintf(stream, "%02x", (unsigned)bytes[index]);
    }
}
