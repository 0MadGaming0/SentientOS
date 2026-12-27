# SentientOS Phase 2 - Narrowly Scoped Windows Filesystem Bridge
# Receives a single JSON request on stdin. NEVER evaluates arbitrary commands.
# Only supports: resolve_desktop, mkdir, create_file, move_file, inspect,
# read_hash, recover_remove_file, recover_remove_dir, recover_restore_move.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-JsonResponse {
    param([hashtable]$Obj)
    $json = $Obj | ConvertTo-Json -Depth 6 -Compress
    [Console]::Out.WriteLine($json)
}

function Resolve-DesktopPath {
    $p = [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
    if ([string]::IsNullOrWhiteSpace($p)) {
        $p = [Environment]::GetFolderPath([Environment+SpecialFolder]::Desktop)
    }
    if ([string]::IsNullOrWhiteSpace($p)) {
        throw "Could not resolve Windows Desktop Known Folder."
    }
    return [System.IO.Path]::GetFullPath($p)
}

function Resolve-DownloadsPath {
    $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $guid = '{374DE290-123F-4565-9164-39C4925E467B}'
    $p = $null
    if (Test-Path -LiteralPath $regPath) {
        $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue
        if ($props -and $props.PSObject.Properties[$guid] -and -not [string]::IsNullOrWhiteSpace($props.$guid)) {
            $p = [Environment]::ExpandEnvironmentVariables([string]$props.$guid)
        }
    }
    if ([string]::IsNullOrWhiteSpace($p)) {
        $userProf = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
        if (-not [string]::IsNullOrWhiteSpace($userProf)) {
            $p = Join-Path $userProf 'Downloads'
        }
    }
    if ([string]::IsNullOrWhiteSpace($p)) {
        throw "Could not resolve Windows Downloads Known Folder."
    }
    return [System.IO.Path]::GetFullPath($p)
}

function Resolve-AuthorizedRoot {
    param([string]$Scope)
    $s = if ([string]::IsNullOrWhiteSpace($Scope)) { 'desktop' } else { $Scope.Trim().ToLowerInvariant() }
    if ($s -eq 'desktop') { return (Resolve-DesktopPath) }
    if ($s -eq 'downloads') { return (Resolve-DownloadsPath) }
    throw "Unauthorized Windows scope: $Scope"
}

$script:ProtectedNames = @(
    '.sentientos_quarantine',
    'desktop.ini',
    'windows',
    'system32',
    'program files',
    'program files (x86)',
    'users'
)

function Assert-NotProtectedPath {
    param([string]$RelativePath)
    $normalized = $RelativePath.Replace('/', '\')
    foreach ($part in $normalized.Split('\')) {
        if ($script:ProtectedNames -contains $part.ToLowerInvariant()) {
            throw "Protected path cannot be modified or deleted: $RelativePath"
        }
    }
}

function Assert-NoReparsePoint {
    param(
        [string]$RootPath,
        [string]$TargetPath
    )
    $rootFull = [System.IO.Path]::GetFullPath($RootPath).TrimEnd('\')
    $targetFull = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')

    if (-not $targetFull.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        $prefix = $rootFull + '\'
        if (-not $targetFull.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Canonical path escapes authorized root."
        }
    }

    # Walk each segment from root to target checking for reparse points (symlinks/junctions)
    $cur = $rootFull
    if (Test-Path -LiteralPath $cur) {
        $rootItem = Get-Item -LiteralPath $cur -Force
        if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Authorized root is a reparse point."
        }
    }
    $rel = $targetFull.Substring($rootFull.Length).TrimStart('\')
    if (-not [string]::IsNullOrEmpty($rel)) {
        foreach ($seg in $rel.Split('\')) {
            if ($seg -eq '..' -or $seg -eq '.' -or [string]::IsNullOrWhiteSpace($seg)) {
                throw "Invalid path segment detected."
            }
            $cur = Join-Path $cur $seg
            if (Test-Path -LiteralPath $cur) {
                $item = Get-Item -LiteralPath $cur -Force
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Symlink or reparse point detected inside path."
                }
            }
        }
    }
    return $targetFull
}

function Resolve-ContainedPath {
    param(
        [string]$RootPath,
        [string]$RelativePath
    )
    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        throw "Relative path must be non-empty."
    }
    if ($RelativePath.Contains([char]0)) {
        throw "Path contains null byte."
    }
    if ([System.IO.Path]::IsPathRooted($RelativePath) -or $RelativePath -match '^[a-zA-Z]:' -or $RelativePath.StartsWith('\\') -or $RelativePath.StartsWith('//')) {
        throw "Absolute, drive, or UNC paths are forbidden."
    }
    $normalized = $RelativePath.Replace('/', '\')
    $parts = $normalized.Split('\')
    foreach ($part in $parts) {
        if ($part -eq '..' -or $part -eq '.' -or [string]::IsNullOrWhiteSpace($part)) {
            throw "Path traversal or empty segment is forbidden."
        }
    }
    $rootFull = [System.IO.Path]::GetFullPath($RootPath).TrimEnd('\')
    $combined = [System.IO.Path]::GetFullPath((Join-Path $rootFull $normalized))
    return (Assert-NoReparsePoint -RootPath $rootFull -TargetPath $combined)
}

function Get-FileSha256 {
    param([string]$Path)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $sha.ComputeHash($stream)
            return ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

try {
    $raw = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Empty request payload."
    }
    $req = $raw | ConvertFrom-Json
    $op = [string]$req.op

    $desktop = Resolve-DesktopPath

    switch ($op) {
        'resolve_desktop' {
            $isReparse = $false
            if (Test-Path -LiteralPath $desktop) {
                $dItem = Get-Item -LiteralPath $desktop -Force
                $isReparse = (($dItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            }
            Write-JsonResponse @{
                ok = $true
                op = $op
                desktop_path = $desktop
                exists = (Test-Path -LiteralPath $desktop)
                is_reparse_point = $isReparse
            }
        }
        'resolve_root' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $rootPath = Resolve-AuthorizedRoot -Scope $scope
            $isReparse = $false
            if (Test-Path -LiteralPath $rootPath) {
                $rItem = Get-Item -LiteralPath $rootPath -Force
                $isReparse = (($rItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            }
            Write-JsonResponse @{
                ok = $true
                op = $op
                scope = $scope.Trim().ToLowerInvariant()
                root_path = $rootPath
                exists = (Test-Path -LiteralPath $rootPath)
                is_reparse_point = $isReparse
            }
        }
        'mkdir' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $expectedRoot }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($expectedRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            $existed = Test-Path -LiteralPath $target
            if ($existed) {
                $item = Get-Item -LiteralPath $target -Force
                if (-not $item.PSIsContainer) {
                    throw "Destination exists and is not a directory."
                }
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; existed_before = $true; created = $false; is_dir = $true }
            } else {
                New-Item -ItemType Directory -Path $target -Force:$false | Out-Null
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; existed_before = $false; created = $true; is_dir = $true }
            }
        }
        'create_file' {
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $desktop }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($desktop.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $target = Resolve-ContainedPath -RootPath $desktop -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            $ext = [System.IO.Path]::GetExtension($target).ToLowerInvariant()
            if ($ext -ne '.txt' -and $ext -ne '.md') {
                throw "Unsupported file extension: $ext"
            }
            $overwrite = [bool]$req.overwrite
            if ((Test-Path -LiteralPath $target) -and (-not $overwrite)) {
                throw "Destination already exists (overwrite disabled)."
            }
            $parent = [System.IO.Path]::GetDirectoryName($target)
            Assert-NoReparsePoint -RootPath $desktop -TargetPath $parent | Out-Null
            if (-not (Test-Path -LiteralPath $parent)) {
                throw "Parent directory does not exist."
            }
            $content = [string]$req.content
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($content)
            $maxBytes = if ($req.PSObject.Properties['max_bytes'] -and $req.max_bytes) { [int]$req.max_bytes } else { 65536 }
            if ($bytes.Length -gt $maxBytes) {
                throw "Content exceeds maximum allowed file size."
            }
            $mode = if ($overwrite) { [System.IO.FileMode]::Create } else { [System.IO.FileMode]::CreateNew }
            $fs = New-Object System.IO.FileStream($target, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $fs.Write($bytes, 0, $bytes.Length)
            } finally {
                $fs.Dispose()
            }
            $hash = Get-FileSha256 -Path $target
            Write-JsonResponse @{
                ok = $true
                op = $op
                path = $target
                bytes_written = $bytes.Length
                sha256 = $hash
                created = $true
            }
        }
        'move_file' {
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $desktop }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($desktop.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $src = Resolve-ContainedPath -RootPath $desktop -RelativePath ([string]$req.src_rel)
            $dst = Resolve-ContainedPath -RootPath $desktop -RelativePath ([string]$req.dst_rel)
            Assert-NotProtectedPath -RelativePath ([string]$req.src_rel)
            Assert-NotProtectedPath -RelativePath ([string]$req.dst_rel)
            if (-not (Test-Path -LiteralPath $src)) {
                throw "Source file does not exist."
            }
            $srcItem = Get-Item -LiteralPath $src -Force
            if ($srcItem.PSIsContainer) {
                throw "Recursive directory moves are disabled."
            }
            if (($srcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Moving symlink or reparse point is forbidden."
            }
            if (Test-Path -LiteralPath $dst) {
                throw "Destination already exists (collision rejected)."
            }
            $dstParent = [System.IO.Path]::GetDirectoryName($dst)
            Assert-NoReparsePoint -RootPath $desktop -TargetPath $dstParent | Out-Null
            if (-not (Test-Path -LiteralPath $dstParent)) {
                throw "Destination parent directory does not exist."
            }
            $srcHash = Get-FileSha256 -Path $src
            [System.IO.File]::Copy($src, $dst, $false)
            $dstHash = Get-FileSha256 -Path $dst
            if ($dstHash -ne $srcHash) {
                Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
                throw "Destination hash verification failed; source preserved."
            }
            [System.IO.File]::Delete($src)
            Write-JsonResponse @{
                ok = $true
                op = $op
                src = $src
                dst = $dst
                sha256 = $dstHash
                moved = $true
            }
        }
        'inspect' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            if (-not (Test-Path -LiteralPath $target)) {
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; exists = $false }
            } else {
                $item = Get-Item -LiteralPath $target -Force
                $isReparse = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
                $info = @{
                    ok = $true
                    op = $op
                    path = $target
                    exists = $true
                    is_dir = [bool]$item.PSIsContainer
                    is_reparse_point = $isReparse
                }
                if (-not $item.PSIsContainer -and -not $isReparse) {
                    $info.size_bytes = [int64]$item.Length
                    $info.sha256 = Get-FileSha256 -Path $target
                }
                Write-JsonResponse $info
            }
        }
        'recover_remove_file' {
            $target = Resolve-ContainedPath -RootPath $desktop -RelativePath ([string]$req.rel_path)
            if (-not (Test-Path -LiteralPath $target)) {
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; removed = $false; reason = 'already_missing' }
            } else {
                $item = Get-Item -LiteralPath $target -Force
                if ($item.PSIsContainer) {
                    throw "Expected file for recovery removal, found directory."
                }
                $expectedHash = [string]$req.expected_sha256
                if (-not [string]::IsNullOrEmpty($expectedHash)) {
                    $actualHash = Get-FileSha256 -Path $target
                    if ($actualHash -ne $expectedHash) {
                        throw "Recovery aborted: file hash no longer matches created artifact."
                    }
                }
                [System.IO.File]::Delete($target)
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; removed = $true }
            }
        }
        'recover_remove_dir' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            if (-not (Test-Path -LiteralPath $target)) {
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; removed = $false; reason = 'already_missing' }
            } else {
                $item = Get-Item -LiteralPath $target -Force
                if (-not $item.PSIsContainer) {
                    throw "Expected directory for recovery removal, found file."
                }
                $children = @(Get-ChildItem -LiteralPath $target -Force)
                if ($children.Count -gt 0) {
                    throw "Recovery aborted: directory is not empty."
                }
                Remove-Item -LiteralPath $target -Force:$false
                Write-JsonResponse @{ ok = $true; op = $op; path = $target; removed = $true }
            }
        }
        'recover_restore_move' {
            $src = Resolve-ContainedPath -RootPath $desktop -RelativePath ([string]$req.src_rel)
            $dst = Resolve-ContainedPath -RootPath $desktop -RelativePath ([string]$req.dst_rel)
            Assert-NotProtectedPath -RelativePath ([string]$req.src_rel)
            Assert-NotProtectedPath -RelativePath ([string]$req.dst_rel)
            $expectedHash = [string]$req.expected_sha256
            if (Test-Path -LiteralPath $src) {
                throw "Recovery aborted: original source path already exists."
            }
            if (-not (Test-Path -LiteralPath $dst)) {
                throw "Recovery aborted: moved destination not found."
            }
            if (-not [string]::IsNullOrEmpty($expectedHash)) {
                $actualHash = Get-FileSha256 -Path $dst
                if ($actualHash -ne $expectedHash) {
                    throw "Recovery aborted: destination hash mismatch."
                }
            }
            [System.IO.File]::Copy($dst, $src, $false)
            $restoredHash = Get-FileSha256 -Path $src
            if (-not [string]::IsNullOrEmpty($expectedHash) -and $restoredHash -ne $expectedHash) {
                Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
                throw "Recovery aborted: restored source hash mismatch."
            }
            [System.IO.File]::Delete($dst)
            Write-JsonResponse @{ ok = $true; op = $op; src = $src; dst = $dst; restored = $true }
        }
        'delete_file' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $expectedRoot }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($expectedRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            if (-not (Test-Path -LiteralPath $target)) {
                throw "File not found."
            }
            $item = Get-Item -LiteralPath $target -Force
            if ($item.PSIsContainer) {
                throw "Target is a directory, not a file."
            }
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Deleting symlink or reparse point is forbidden."
            }
            [System.IO.File]::Delete($target)
            Write-JsonResponse @{ ok = $true; op = $op; path = $target; deleted = $true }
        }
        'delete_dir' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $expectedRoot }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($expectedRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            if (-not (Test-Path -LiteralPath $target)) {
                throw "Directory not found."
            }
            $item = Get-Item -LiteralPath $target -Force
            if (-not $item.PSIsContainer) {
                throw "Target is not a directory."
            }
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Deleting symlink or reparse point directory is forbidden."
            }
            $children = @(Get-ChildItem -LiteralPath $target -Force)
            if ($children.Count -gt 0) {
                throw "Cannot delete non-empty directory (recursive deletion is disabled)."
            }
            Remove-Item -LiteralPath $target -Force:$false
            Write-JsonResponse @{ ok = $true; op = $op; path = $target; deleted = $true }
        }
        'scan_tree' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $expectedRoot }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($expectedRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            if (-not (Test-Path -LiteralPath $target)) {
                throw "Directory not found."
            }
            $rootItem = Get-Item -LiteralPath $target -Force
            if (-not $rootItem.PSIsContainer) {
                throw "Target is not a directory."
            }
            if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Symlink, junction, or reparse point directory is forbidden."
            }
            $fileCount = 0
            $dirCount = 0
            $totalBytes = [int64]0
            $items = New-Object System.Collections.Generic.List[string]
            $sigLines = New-Object System.Collections.Generic.List[string]
            $stack = New-Object System.Collections.Generic.Stack[string]
            $stack.Push($target)
            while ($stack.Count -gt 0) {
                $cur = $stack.Pop()
                foreach ($child in @(Get-ChildItem -LiteralPath $cur -Force)) {
                    if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        throw "Symlink, junction, or reparse point detected inside tree: $($child.Name)"
                    }
                    $rel = $child.FullName.Substring($target.Length).TrimStart('\').Replace('\', '/')
                    if ($child.PSIsContainer) {
                        $dirCount++
                        $items.Add("$rel/")
                        $sigLines.Add("D|$rel|0|$($child.LastWriteTimeUtc.Ticks)")
                        $stack.Push($child.FullName)
                    } else {
                        $fileCount++
                        $sz = [int64]$child.Length
                        $totalBytes += $sz
                        $items.Add($rel)
                        $sigLines.Add("F|$rel|$sz|$($child.LastWriteTimeUtc.Ticks)")
                    }
                }
            }
            $items.Sort([System.StringComparer]::Ordinal)
            $sigLines.Sort([System.StringComparer]::Ordinal)
            $sigText = ($sigLines -join "`n")
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sigText))
                $manifestHash = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
            } finally {
                $sha.Dispose()
            }
            Write-JsonResponse @{
                ok = $true
                op = $op
                path = $target
                file_count = $fileCount
                dir_count = $dirCount
                total_bytes = $totalBytes
                items = @($items)
                manifest_hash = $manifestHash
            }
        }
        'delete_tree' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $root = if ($req.PSObject.Properties['root'] -and $req.root) { [string]$req.root } else { $expectedRoot }
            if (-not ([System.IO.Path]::GetFullPath($root).TrimEnd('\').Equals($expectedRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase))) {
                throw "Unauthorized root directory."
            }
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            $expectedHash = [string]$req.expected_manifest_hash
            if ([string]::IsNullOrWhiteSpace($expectedHash)) {
                throw "Missing expected manifest hash."
            }
            $opId = [string]$req.operation_id
            if ([string]::IsNullOrWhiteSpace($opId) -or $opId -notmatch '^[\w\-]+$') {
                throw "Invalid operation_id for quarantine."
            }
            if (-not (Test-Path -LiteralPath $target)) {
                throw "Directory not found."
            }
            $rootItem = Get-Item -LiteralPath $target -Force
            if (-not $rootItem.PSIsContainer) {
                throw "Target is not a directory."
            }
            if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Symlink, junction, or reparse point directory is forbidden."
            }
            $fileCount = 0
            $dirCount = 0
            $totalBytes = [int64]0
            $sigLines = New-Object System.Collections.Generic.List[string]
            $stack = New-Object System.Collections.Generic.Stack[string]
            $stack.Push($target)
            while ($stack.Count -gt 0) {
                $cur = $stack.Pop()
                foreach ($child in @(Get-ChildItem -LiteralPath $cur -Force)) {
                    if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        throw "Symlink, junction, or reparse point detected inside tree: $($child.Name)"
                    }
                    $rel = $child.FullName.Substring($target.Length).TrimStart('\').Replace('\', '/')
                    if ($child.PSIsContainer) {
                        $dirCount++
                        $sigLines.Add("D|$rel|0|$($child.LastWriteTimeUtc.Ticks)")
                        $stack.Push($child.FullName)
                    } else {
                        $fileCount++
                        $sz = [int64]$child.Length
                        $totalBytes += $sz
                        $sigLines.Add("F|$rel|$sz|$($child.LastWriteTimeUtc.Ticks)")
                    }
                }
            }
            $sigLines.Sort([System.StringComparer]::Ordinal)
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($sigLines -join "`n")))
                $currentHash = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
            } finally {
                $sha.Dispose()
            }
            if ($currentHash -ne $expectedHash.ToLowerInvariant()) {
                throw "Tree modified after approval (manifest mismatch)."
            }
            [System.IO.Directory]::Delete($target, $true)
            Write-JsonResponse @{
                ok = $true
                op = $op
                path = $target
                deleted = $true
                permanently_deleted = $true
                recoverable = $false
                file_count = $fileCount
                dir_count = $dirCount
                total_bytes = $totalBytes
                manifest_hash = $currentHash
            }
        }
        'get_quarantine_meta' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $opId = [string]$req.operation_id
            if ([string]::IsNullOrWhiteSpace($opId) -or $opId -notmatch '^[\w\-]+$') {
                throw "Invalid operation_id."
            }
            $metaPath = Join-Path (Join-Path (Join-Path $expectedRoot '.sentientos_quarantine') $opId) 'manifest.json'
            Assert-NoReparsePoint -RootPath $expectedRoot -TargetPath $metaPath | Out-Null
            if (-not (Test-Path -LiteralPath $metaPath)) {
                Write-JsonResponse @{ ok = $false; error = 'Quarantine metadata not found.' }
            } else {
                $rawMeta = [System.IO.File]::ReadAllText($metaPath, [System.Text.Encoding]::UTF8)
                $metaObj = $rawMeta | ConvertFrom-Json
                Write-JsonResponse @{ ok = $true; op = $op; meta = $metaObj; manifest_path = $metaPath }
            }
        }
        'recover_restore_tree' {
            $scope = if ($req.PSObject.Properties['scope'] -and $req.scope) { [string]$req.scope } else { 'desktop' }
            $expectedRoot = Resolve-AuthorizedRoot -Scope $scope
            $opId = if ($req.PSObject.Properties['operation_id']) { [string]$req.operation_id } else { '' }
            $target = Resolve-ContainedPath -RootPath $expectedRoot -RelativePath ([string]$req.rel_path)
            Assert-NotProtectedPath -RelativePath ([string]$req.rel_path)
            $qPath = [System.IO.Path]::GetFullPath([string]$req.quarantine_path)
            Assert-NoReparsePoint -RootPath $expectedRoot -TargetPath $qPath | Out-Null
            $qRootPrefix = (Join-Path $expectedRoot '.sentientos_quarantine').TrimEnd('\') + '\'
            if (-not $qPath.StartsWith($qRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Recovery aborted: quarantine path is outside managed quarantine root."
            }
            if (-not [string]::IsNullOrWhiteSpace($opId)) {
                $metaPath = Join-Path (Join-Path (Join-Path $expectedRoot '.sentientos_quarantine') $opId) 'manifest.json'
                Assert-NoReparsePoint -RootPath $expectedRoot -TargetPath $metaPath | Out-Null
                if (-not (Test-Path -LiteralPath $metaPath)) {
                    throw "Recovery aborted: quarantine metadata missing."
                }
                $metaObj = ([System.IO.File]::ReadAllText($metaPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
                if ([string]$metaObj.operation_id -ne $opId -or [string]$metaObj.original_rel -ne [string]$req.rel_path) {
                    throw "Recovery aborted: quarantine metadata mismatch."
                }
                if ($req.PSObject.Properties['expected_manifest_hash'] -and $req.expected_manifest_hash) {
                    if ([string]$metaObj.manifest_hash -ne [string]$req.expected_manifest_hash) {
                        throw "Recovery aborted: manifest hash mismatch."
                    }
                }
            }
            if (Test-Path -LiteralPath $target) {
                throw "Recovery aborted: original directory path already exists."
            }
            if (-not (Test-Path -LiteralPath $qPath)) {
                throw "Recovery aborted: quarantined directory not found."
            }
            [System.IO.Directory]::Move($qPath, $target)
            Write-JsonResponse @{ ok = $true; op = $op; path = $target; restored = $true }
        }
        default {
            throw "Unsupported bridge operation: $op"
        }
    }
} catch {
    Write-JsonResponse @{
        ok = $false
        error = $_.Exception.Message
    }
    exit 1
}
