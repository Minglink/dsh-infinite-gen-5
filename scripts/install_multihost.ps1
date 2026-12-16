# Multi-Host Plugin Installer for Infinite Gen 5 (IG5)
# Installs or updates IG5 for Antigravity (反重力), Claude Code, and/or OpenAI Codex CLI
# while sharing a single runtime directory (zero duplication of the ~413 MB engine pack).

[CmdletBinding()]
param(
    [string[]]$Targets = @('antigravity'),
    [ValidateSet('auto', 'two-step', 'tiered')]
    [string]$ApprovalPolicy = 'auto',
    [ValidateSet('full', 'core')]
    [string]$Toolset = 'full',
    [string]$RuntimeRoot = '',
    [string]$AntigravityPluginsDir = '',
    [string]$CodexHome = '',
    [string]$ClaudeConfigPath = '',
    [string]$ClaudeHome = '',
    [string]$DshRoot = ''
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$McpServerPath = (Join-Path $RepoRoot 'mcp_server.js').Replace('\', '/')

if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot 'mcp_server.js'))) {
    throw "Cannot locate mcp_server.js under $RepoRoot"
}

$ResolvedRuntime = $RuntimeRoot
if (-not $ResolvedRuntime) {
    $Candidates = @(
        (Join-Path $RepoRoot 'runtimes'),
        (Join-Path $HOME '.ig5\runtimes'),
        (Join-Path $HOME '.dsh\plugins\dsh-infinite-gen-5\runtimes')
    )
    foreach ($c in $Candidates) {
        if ((Test-Path -LiteralPath (Join-Path $c 'ghidra\runtime.json')) -or (Test-Path -LiteralPath (Join-Path $c 'x64dbg\runtime.json'))) {
            $ResolvedRuntime = (Resolve-Path -LiteralPath $c).Path
            break
        }
    }
}

$NormalizedTargets = @($Targets | ForEach-Object { $_.Split(',') } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })

$DshOverrides = [ordered]@{}
if ($PSBoundParameters.ContainsKey('Toolset')) { $DshOverrides['toolset'] = $Toolset }
if ($PSBoundParameters.ContainsKey('ApprovalPolicy')) {
    $DshOverrides['approvalMode'] = if ($ApprovalPolicy -eq 'auto') { 'auto' } else { 'strict' }
}

# Write a complete replacement in the same directory. A second update must
# never destroy the backup from the first update.
function Set-IG5ConfigText {
    param([string]$Path, [string]$Original, [string]$Updated)
    if ($Original -ceq $Updated) { return }
    $tmp = "$Path.tmp-ig5-$([Guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::WriteAllText($tmp, $Updated, [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($Path)) {
            if ([IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false, $true)) -cne $Original) {
                throw "Configuration changed during update: $Path"
            }
            $backup = "$Path.bak-ig5"
            if (Test-Path -LiteralPath $backup) { $backup += "-$([Guid]::NewGuid().ToString('N'))" }
            [IO.File]::Replace($tmp, $Path, $backup)
        } elseif ($Original.Length) {
            throw "Configuration disappeared during update: $Path"
        } else {
            [IO.File]::Move($tmp, $Path)
        }
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    }
}

# Split only at top-level line endings. Array continuations and text inside
# multiline strings (including lines that look like table names) stay intact.
function Get-IG5TomlStatements {
    param([string]$Text, [switch]$InlineFields)
    $token = @'
(?sx)
    """ (?: \\ . | (?! """) [^\\] )* """ "{0,2}
  | ''' .*? ''' '{0,2}
  | " (?: \\ [^\r\n] | [^"\\\r\n] )* "
  | ' [^'\r\n]* '
  | \# [^\r\n]*
  | (?<open> [\[{] ) | (?<close> [\]}] )
  | (?<eol> \r?\n ) | (?<comma> , ) | (?<invalid> ["'] )
'@
    $start = 0
    $depth = 0
    foreach ($part in [regex]::Matches($Text, $token)) {
        if ($part.Groups['open'].Success) { $depth++ }
        elseif ($part.Groups['close'].Success) { $depth-- }
        elseif ($depth -eq 0 -and ($part.Groups['eol'].Success -or ($InlineFields -and $part.Groups['comma'].Success))) {
            $end = $part.Index + $part.Length
            $Text.Substring($start, $end - $start)
            $start = $end
        }
        if ($depth -lt 0 -or $part.Groups['invalid'].Success) { throw 'Cannot safely parse Codex TOML. No configuration was written.' }
    }
    if ($depth -ne 0) { throw 'Unbalanced Codex TOML. No configuration was written.' }
    if ($start -lt $Text.Length) { $Text.Substring($start) }
}

function Update-IG5CodexToml {
    param([string]$Text)
    $eol = if ($Text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $server = '(?:mcp_servers|"mcp_servers"|''mcp_servers'')[ \t]*\.[ \t]*(?:ig5_workbench|"ig5_workbench"|''ig5_workbench'')'
    $header = '^[ \t]*\[[ \t]*' + $server + '[ \t]*\][ \t]*(?:#[^\r\n]*)?\r?\n?$'
    $envHeader = '^[ \t]*\[[ \t]*' + $server + '[ \t]*\.[ \t]*(?:env|"env"|''env'')[ \t]*\][ \t]*(?:#[^\r\n]*)?\r?\n?$'
    $statements = @(Get-IG5TomlStatements $Text)
    $envTable = @($statements -cmatch $envHeader).Count -gt 0
    $entries = @("IG5_TOOLSET = `"$Toolset`"", "IG5_APPROVAL_POLICY = `"$ApprovalPolicy`"")
    if ($ResolvedRuntime) { $entries += "IG5_RUNTIME_ROOT = `"$($ResolvedRuntime.Replace('\', '/'))`"" }
    $settings = @('command = "node"', "args = [`"$McpServerPath`", `"--toolset`", `"$Toolset`"]")
    $managedKey = '["'']?IG5_(?:TOOLSET|APPROVAL_POLICY' + $(if ($ResolvedRuntime) { '|RUNTIME_ROOT' }) + ')["'']?[ \t]*='
    if (-not $envTable) {
        $inServer = $false
        foreach ($line in $statements) {
            if ($line -cmatch '^[ \t]*\[') { $inServer = $line -cmatch $header }
            if (-not $inServer) { continue }
            if ($line -cmatch '^[ \t]*["'']?env["'']?[ \t]*\.') {
                throw 'Cannot safely merge dotted env keys. Use an inline or separate TOML env table.'
            }
            if ($line -cmatch '^[ \t]*["'']?env["'']?[ \t]*=') {
                if ($line -cnotmatch '^[ \t]*["'']?env["'']?[ \t]*=[ \t]*\{(.*)\}[ \t]*(?:#[^\r\n]*)?\r?\n?$') {
                    throw 'Cannot safely merge this Codex env value. No configuration was written.'
                }
                $fields = Get-IG5TomlStatements $Matches[1] -InlineFields
                foreach ($field in $fields) {
                    $trimmed = $field.Trim().TrimEnd(',').TrimEnd()
                    if ($trimmed -and $trimmed -cnotmatch ('^' + $managedKey)) { $entries += $trimmed }
                }
            }
        }
        $settings += 'env = { ' + ($entries -join ', ') + ' }'
    }
    $output = [Text.StringBuilder]::new()
    $inServer = $false
    $inEnv = $false
    $seen = $false
    foreach ($line in $statements) {
        if ($line -cmatch '^[ \t]*\[') {
            $inServer = $line -cmatch $header
            $inEnv = $line -cmatch $envHeader
            if ($inServer -or $inEnv) {
                [void]$output.Append($line)
                if (-not $line.EndsWith("`n")) { [void]$output.Append($eol) }
                if ($inServer) {
                    if ($seen) { throw 'Duplicate IG5 server tables in config.toml. No configuration was written.' }
                    $seen = $true
                    [void]$output.Append(($settings -join $eol) + $eol)
                } else {
                    [void]$output.Append(($entries -join $eol) + $eol)
                }
                continue
            }
        }
        # Keep other settings, comments, and adjacent tables byte-for-byte.
        if ($inServer -and $line -cmatch '^[ \t]*["'']?(?:command|args|env)["'']?[ \t]*=') { continue }
        if ($inEnv -and $line -cmatch ('^[ \t]*' + $managedKey)) { continue }
        [void]$output.Append($line)
    }
    if (-not $seen) {
        if ($Text.Length -and -not $Text.EndsWith("`n")) { [void]$output.Append($eol) }
        [void]$output.Append('[mcp_servers.ig5_workbench]' + $eol + ($settings -join $eol) + $eol)
    }
    return $output.ToString()
}

# The standard Cordis patch is a sequence of plugin entries. Edit only
# direct scalar children of this plugin's config, preserving nested options,
# comments and any other plugins. Leave unsupported YAML forms untouched.
function Update-IG5DshPatch {
    param([string]$Text, [System.Collections.IDictionary]$Overrides)
    $eol = if ($Text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = [regex]::Split($Text, '(?<=\n)')
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -cnotmatch '^( *)- ( +)?id:[ \t]*["'']?dsh-infinite-gen-5["'']?[ \t]*(?:#[^\r\n]*)?\r?\n?$') { continue }
        $base = $Matches[1].Length
        $field = ' ' * ($base + 2 + $Matches[2].Length)
        $config = -1
        for ($j = $i + 1; $j -lt $lines.Length; $j++) {
            if ($lines[$j] -match '^\s*(?:#.*)?$') { continue }
            if ($lines[$j] -notmatch ('^ {' + ($base + 1) + '}')) { break }
            if ($lines[$j] -cmatch ('^' + $field + 'config:')) { $config = $j; break }
        }
        if ($config -lt 0) {
            $lines[$i] = $lines[$i].TrimEnd([char[]]"`r`n") + $eol + $field + 'config:' + $eol
            $config = $i
        } elseif ($lines[$config] -cnotmatch ('^' + $field + 'config:[ \t]*(?:#[^\r\n]*)?\r?\n?$')) {
            throw 'Cannot safely update a non-block IG5 config in cordis.patch.yml.'
        }
        $indent = $null
        $found = @{}
        for ($k = $config + 1; $k -lt $lines.Length; $k++) {
            if ($lines[$k] -match '^\s*(?:#.*)?$') { continue }
            if ($lines[$k] -notmatch ('^(' + $field + ' +)\S')) { break }
            if (-not $indent) { $indent = $Matches[1] }
            if ($Matches[1] -ne $indent) { continue }
            foreach ($key in $Overrides.Keys) {
                if ($lines[$k] -cnotmatch ('^' + $indent + '["'']?' + $key + '["'']?[ \t]*:')) { continue }
                if ($lines[$k] -cnotmatch '^([^:]+:[ \t]*)["'']?[\w-]+["'']?([ \t]*(?:#[^\r\n]*)?\r?\n?)$') {
                    throw "Cannot safely update IG5 $key in cordis.patch.yml."
                }
                $lines[$k] = $Matches[1] + $Overrides[$key] + $Matches[2]
                $found[$key] = $true
            }
        }
        if (-not $indent) { $indent = $field + '  ' }
        foreach ($key in $Overrides.Keys) {
            if (-not $found[$key]) {
                if (-not $lines[$config].EndsWith("`n")) { $lines[$config] += $eol }
                $lines[$config] += $indent + $key + ': ' + $Overrides[$key] + $eol
            }
        }
    }
    return ($lines -join '')
}

function Install-IG5Antigravity {
    $PluginsBase = if ($AntigravityPluginsDir) { $AntigravityPluginsDir } else { Join-Path $HOME '.gemini\config\plugins' }
    $Dest = Join-Path $PluginsBase 'ig5-workbench'
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null

    $TemplateRoot = Join-Path $RepoRoot 'hosts\antigravity'
    Copy-Item -LiteralPath (Join-Path $TemplateRoot 'plugin.json') -Destination (Join-Path $Dest 'plugin.json') -Force
    if (Test-Path -LiteralPath (Join-Path $TemplateRoot 'README.md')) {
        Copy-Item -LiteralPath (Join-Path $TemplateRoot 'README.md') -Destination (Join-Path $Dest 'README.md') -Force
    }

    foreach ($sub in @('assets', 'rules', 'agents', 'sidecars')) {
        $srcSub = Join-Path $TemplateRoot $sub
        if (-not (Test-Path -LiteralPath $srcSub)) { continue }
        $dstSub = Join-Path $Dest $sub
        New-Item -ItemType Directory -Path $dstSub -Force | Out-Null
        Copy-Item -Path (Join-Path $srcSub '*') -Destination $dstSub -Recurse -Force
    }

    # Write source binding for the Antigravity Sidecar UI panel
    $SidecarDir = Join-Path $Dest 'sidecars\ig5_panel'
    if (Test-Path -LiteralPath $SidecarDir) {
        $Binding = [ordered]@{
            bridgeClient = 'antigravity'
            toolset = $Toolset
            approvalPolicy = $ApprovalPolicy
            repoRoot    = $RepoRoot.Replace('\', '/')
            runtimeRoot = if ($ResolvedRuntime) { $ResolvedRuntime.Replace('\', '/') } else { '' }
        }
        [IO.File]::WriteAllText((Join-Path $SidecarDir 'ig5_source.json'), ($Binding | ConvertTo-Json -Depth 4) + "`n", (New-Object System.Text.UTF8Encoding($false)))
    }

    # Copy all 8 core IG5 skills + /ig5 unified command router skill
    $dstSkills = Join-Path $Dest 'skills'
    if (Test-Path -LiteralPath $dstSkills) { Remove-Item -LiteralPath $dstSkills -Recurse -Force }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'skills') -Destination $dstSkills -Recurse -Force
    $hostExtraSkills = Join-Path $TemplateRoot 'skills'
    if (Test-Path -LiteralPath $hostExtraSkills) {
        Get-ChildItem -LiteralPath $hostExtraSkills -Directory | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $dstSkills $_.Name) -Recurse -Force
        }
    }

    $envMap = [ordered]@{
        IG5_BRIDGE_CLIENT   = 'antigravity'
        IG5_TOOLSET         = $Toolset
        IG5_APPROVAL_POLICY = $ApprovalPolicy
    }
    if ($ResolvedRuntime) {
        $envMap['IG5_RUNTIME_ROOT'] = $ResolvedRuntime.Replace('\', '/')
    }

    $mcpConfig = [ordered]@{
        mcpServers = [ordered]@{
            'ig5-workbench' = [ordered]@{
                command = 'node'
                args    = @($McpServerPath, '--toolset', $Toolset)
                cwd     = $RepoRoot.Replace('\', '/')
                env     = $envMap
            }
        }
    }
    $mcpJson = $mcpConfig | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText((Join-Path $Dest 'mcp_config.json'), $mcpJson + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "[OK] Antigravity plugin (toolset=$Toolset, approval=$ApprovalPolicy) installed at: $Dest"
}

function Install-IG5Codex {
    $CodexDir = if ($CodexHome) { $CodexHome } else { Join-Path $HOME '.codex' }
    New-Item -ItemType Directory -Path $CodexDir -Force | Out-Null
    # Reject unsupported TOML before replacing any installed skills.
    $ConfigToml = Join-Path $CodexDir 'config.toml'
    $Existing = if (Test-Path -LiteralPath $ConfigToml) { [IO.File]::ReadAllText($ConfigToml, [Text.UTF8Encoding]::new($false, $true)) } else { '' }
    $Updated = Update-IG5CodexToml $Existing

    $SkillsDest = Join-Path $CodexDir 'skills'
    New-Item -ItemType Directory -Path $SkillsDest -Force | Out-Null
    Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'skills') -Directory | ForEach-Object {
        $targetSkill = Join-Path $SkillsDest $_.Name
        if (Test-Path -LiteralPath $targetSkill) { Remove-Item -LiteralPath $targetSkill -Recurse -Force }
        Copy-Item -LiteralPath $_.FullName -Destination $targetSkill -Recurse -Force
    }
    $ig5CmdSkill = Join-Path $RepoRoot 'hosts\antigravity\skills\ig5'
    if (Test-Path -LiteralPath $ig5CmdSkill) {
        $targetCmd = Join-Path $SkillsDest 'ig5'
        if (Test-Path -LiteralPath $targetCmd) { Remove-Item -LiteralPath $targetCmd -Recurse -Force }
        Copy-Item -LiteralPath $ig5CmdSkill -Destination $targetCmd -Recurse -Force
    }

    Set-IG5ConfigText $ConfigToml $Existing $Updated
    Write-Host "[OK] Codex MCP server & 9 IG5 skills installed in: $CodexDir"
}

function Install-IG5Claude {
    $ClaudeDir = if ($ClaudeHome) { $ClaudeHome } elseif ($ClaudeConfigPath) {
        Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ClaudeConfigPath))) '.claude'
    } else { Join-Path $HOME '.claude' }
    New-Item -ItemType Directory -Path (Join-Path $ClaudeDir 'skills') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ClaudeDir 'agents') -Force | Out-Null

    Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'skills') -Directory | ForEach-Object {
        $targetSkill = Join-Path (Join-Path $ClaudeDir 'skills') $_.Name
        if (Test-Path -LiteralPath $targetSkill) { Remove-Item -LiteralPath $targetSkill -Recurse -Force }
        Copy-Item -LiteralPath $_.FullName -Destination $targetSkill -Recurse -Force
    }
    $ig5CmdSkill = Join-Path $RepoRoot 'hosts\antigravity\skills\ig5'
    if (Test-Path -LiteralPath $ig5CmdSkill) {
        $targetCmd = Join-Path (Join-Path $ClaudeDir 'skills') 'ig5'
        if (Test-Path -LiteralPath $targetCmd) { Remove-Item -LiteralPath $targetCmd -Recurse -Force }
        Copy-Item -LiteralPath $ig5CmdSkill -Destination $targetCmd -Recurse -Force
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'agents\ig5-reverser.md') -Destination (Join-Path $ClaudeDir 'agents\ig5-reverser.md') -Force

    $ClaudeJsonPath = if ($ClaudeConfigPath) { $ClaudeConfigPath } elseif ($ClaudeHome) { Join-Path $ClaudeDir '.claude.json' } else { Join-Path $HOME '.claude.json' }
    $RootObj = if (Test-Path -LiteralPath $ClaudeJsonPath) {
        [IO.File]::ReadAllText($ClaudeJsonPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    } else {
        [pscustomobject]@{}
    }
    if (-not ($RootObj.PSObject.Properties.Name -contains 'mcpServers') -or -not $RootObj.mcpServers) {
        $RootObj | Add-Member -NotePropertyName 'mcpServers' -NotePropertyValue ([pscustomobject]@{}) -Force
    }
    $envObj = [ordered]@{
        IG5_TOOLSET         = $Toolset
        IG5_APPROVAL_POLICY = $ApprovalPolicy
    }
    if ($ResolvedRuntime) { $envObj['IG5_RUNTIME_ROOT'] = $ResolvedRuntime.Replace('\', '/') }
    $serverEntry = [pscustomobject]@{
        command = 'node'
        args    = @($McpServerPath, '--toolset', $Toolset)
        env     = [pscustomobject]$envObj
    }
    $RootObj.mcpServers | Add-Member -NotePropertyName 'ig5-workbench' -NotePropertyValue $serverEntry -Force
    [IO.File]::WriteAllText($ClaudeJsonPath, ($RootObj | ConvertTo-Json -Depth 10) + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "[OK] Claude Code MCP server, subagent & 9 IG5 skills configured at: $ClaudeJsonPath"
}

function Install-IG5Dsh {
    $TargetDsh = if (-not [string]::IsNullOrWhiteSpace($DshRoot)) { $DshRoot } elseif (-not [string]::IsNullOrWhiteSpace($env:DSH_HOME)) { $env:DSH_HOME } else { Join-Path $HOME '.dsh' }
    $DshPluginDir = Join-Path $TargetDsh 'plugins\dsh-infinite-gen-5'
    if (-not (Test-Path -LiteralPath $DshPluginDir)) {
        Write-Warning "[SKIP] DeepSeek Harness was NOT installed. Run install.bat in the portable package or install.ps1 for initial setup. Missing plugin directory: $DshPluginDir"
        return
    }

    . (Join-Path $RepoRoot 'scripts\runtime_pack.ps1')
    $StageSync = Join-Path (Join-Path $TargetDsh 'plugins') (".ig5-multihost-sync-" + [Guid]::NewGuid().ToString('N'))
    try {
        Copy-IG5Pack $RepoRoot $StageSync @('runtimes', 'third_party')
        # Sync all code/config/UI/skills/worker/adapters/docs into live DSH plugin while keeping runtimes/ & third_party/ untouched
        Get-ChildItem -LiteralPath $StageSync -Force | ForEach-Object {
            $dstItem = Join-Path $DshPluginDir $_.Name
            if ($_.Name -eq 'cordis.patch.yml' -and (Test-Path -LiteralPath $dstItem -PathType Leaf)) {
                # Existing bundle defaults can contain user settings too.
                return
            }
            if ($_.PSIsContainer) {
                New-Item -ItemType Directory -Path $dstItem -Force | Out-Null
                Copy-Item -Path (Join-Path $_.FullName '*') -Destination $dstItem -Recurse -Force
            } else {
                Copy-Item -LiteralPath $_.FullName -Destination $dstItem -Force
            }
        }
    } finally {
        if (Test-Path -LiteralPath $StageSync) { Remove-Item -LiteralPath $StageSync -Recurse -Force -ErrorAction SilentlyContinue }
    }

    if ($DshOverrides.Count) {
        $ProfilesDir = Join-Path $TargetDsh 'profiles'
        $patchRoots = @($DshPluginDir)
        if (Test-Path -LiteralPath $ProfilesDir) {
            $patchRoots += @(Get-ChildItem -LiteralPath $ProfilesDir -Directory | ForEach-Object { $_.FullName })
        }
        foreach ($patchRoot in $patchRoots) {
            $PatchYml = Join-Path $patchRoot 'cordis.patch.yml'
            if (Test-Path -LiteralPath $PatchYml -PathType Leaf) {
                $RawYml = [IO.File]::ReadAllText($PatchYml, [Text.UTF8Encoding]::new($false, $true))
                Set-IG5ConfigText $PatchYml $RawYml (Update-IG5DshPatch $RawYml $DshOverrides)
            }
        }
    }
    $PkgVer = (Get-Content -LiteralPath (Join-Path $RepoRoot 'package.json') -Raw -Encoding UTF8 | ConvertFrom-Json).version
    Write-Host "[OK] DeepSeek Harness live plugin synced to v$PkgVer at: $DshPluginDir"
}

foreach ($t in $NormalizedTargets) {
    switch ($t) {
        'antigravity' { Install-IG5Antigravity }
        'codex'       { Install-IG5Codex }
        'claude'      { Install-IG5Claude }
        'dsh'         { Install-IG5Dsh }
        'all' {
            Install-IG5Antigravity
            Install-IG5Claude
            Install-IG5Codex
            if (-not $AntigravityPluginsDir -and -not $CodexHome -and -not $ClaudeConfigPath -and -not $ClaudeHome -or $DshRoot) {
                Install-IG5Dsh
            }
        }
        default { throw "Unsupported target '$t'. Use antigravity, claude, codex, dsh, or all." }
    }
}
