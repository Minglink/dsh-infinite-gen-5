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
    [string]$PiHome = '',
    [string]$DshRoot = ''
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$McpServerPath = (Join-Path $RepoRoot 'mcp_server.js').Replace('\', '/')

if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot 'mcp_server.js'))) {
    throw "Cannot locate mcp_server.js under $RepoRoot"
}

$RuntimeExplicit = -not [string]::IsNullOrWhiteSpace($RuntimeRoot)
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

# Resolve caller-relative locations before mixing PowerShell and .NET file I/O.
if ($ClaudeConfigPath) { $ClaudeConfigPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ClaudeConfigPath) }
if ($ClaudeHome) { $ClaudeHome = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ClaudeHome) }
if ($CodexHome) { $CodexHome = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CodexHome) }
if ($PiHome) { $PiHome = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PiHome) }
if ($AntigravityPluginsDir) { $AntigravityPluginsDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AntigravityPluginsDir) }

$NormalizedTargets = @($Targets | ForEach-Object { $_.Split(',') } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
foreach ($name in $NormalizedTargets) {
    if ($name -notin @('antigravity', 'claude', 'codex', 'pi', 'dsh', 'all')) { throw "Unsupported target '$name'." }
}
if ('all' -in $NormalizedTargets) { $NormalizedTargets = @('all') }

$DshOverrides = [ordered]@{}
if ($PSBoundParameters.ContainsKey('Toolset')) { $DshOverrides['toolset'] = $Toolset }
if ($PSBoundParameters.ContainsKey('ApprovalPolicy')) {
    $DshOverrides['approvalMode'] = if ($ApprovalPolicy -eq 'auto') { 'auto' } else { 'strict' }
}

# Windows PowerShell can silently stringify nested JSON and coerce dates. Send
# the unparsed text and only explicitly supplied preferences to the Node helper.
function Get-IG5McpUpdate {
    param([hashtable]$Request)
    $node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $node) { throw 'Node.js is required to install IG5 MCP hosts. No configuration was written.' }
    $helper = Join-Path $PSScriptRoot 'merge_mcp_config.mjs'
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw "Missing MCP configuration helper: $helper" }
    $Request.server = $McpServerPath
    $Request.root = $RepoRoot.Replace('\', '/')
    $Request.runtime = ([string]$ResolvedRuntime).Replace('\', '/')
    $Request.runtimeExplicit = $RuntimeExplicit
    if ($DshOverrides.Contains('toolset')) { $Request.toolset = $Toolset.ToLowerInvariant() }
    if ($DshOverrides.Contains('approvalMode')) { $Request.approvalPolicy = $ApprovalPolicy.ToLowerInvariant() }
    $json = ConvertTo-Json -InputObject $Request -Depth 5 -Compress
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
    $response = $payload | & $node.Source $helper
    if ($LASTEXITCODE -ne 0 -or -not $response) { throw "Cannot safely merge $($Request.host) configuration." }
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($response)) | ConvertFrom-Json
}

function Read-IG5McpConfig {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $text = [IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false, $true))
    if (-not $text.Trim()) { throw "Empty JSON configuration file: $Path" }
    return $text
}

# Write a complete replacement in the same directory. A second update must
# never destroy the backup from the first update.
function Set-IG5ConfigText {
    param([string]$Path, [string]$Original, [string]$Updated)
    if ([string]::Equals($Original, $Updated, [StringComparison]::Ordinal)) { return }
    $tmp = "$Path.tmp-ig5-$([Guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::WriteAllText($tmp, $Updated, [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($Path)) {
            if (-not [string]::Equals([IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false, $true)), $Original, [StringComparison]::Ordinal)) {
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
    $request = @{ host = 'codex'; managedEnv = @{} }
    $custom = @()
    $managedKey = '["'']?(IG5_(?:TOOLSET|APPROVAL_POLICY|RUNTIME_ROOT))["'']?[ \t]*='
    $existingRuntime = $null
    $inServer = $false
    $inEnv = $false
    $inlineSeen = $false
    if (@($statements -cmatch $envHeader).Count -gt 1) { throw 'Duplicate IG5 env tables in config.toml.' }
    foreach ($line in $statements) {
        if ($line -cmatch '^[ \t]*\[') {
            $inServer = $line -cmatch $header
            $inEnv = $line -cmatch $envHeader
            continue
        }
        if ($inServer -and $line -cmatch '(?s)^[ \t]*["'']?args["'']?[ \t]*=(.*)$') {
            if ($request.ContainsKey('args')) { throw 'Duplicate IG5 args in config.toml.' }
            $request.args = $Matches[1]
        }
        if ($inServer -and $line -cmatch '^[ \t]*["'']?env["'']?[ \t]*\.') {
            throw 'Cannot safely merge dotted env keys. Use an inline or separate TOML env table.'
        }
        if ($inEnv) {
            $fields = @($line)
        } elseif ($inServer -and $line -cmatch '^[ \t]*["'']?env["'']?[ \t]*=') {
            if ($envTable -or $inlineSeen -or $line -cnotmatch '^[ \t]*["'']?env["'']?[ \t]*=[ \t]*\{(.*)\}[ \t]*(?:#[^\r\n]*)?\r?\n?$') {
                throw 'Cannot safely merge this Codex env value. No configuration was written.'
            }
            $inlineSeen = $true
            $fields = @(Get-IG5TomlStatements $Matches[1] -InlineFields)
        } else { continue }
        foreach ($field in $fields) {
            $trimmed = $field.Trim().TrimEnd(',').TrimEnd()
            if ($trimmed -cmatch ('^' + $managedKey)) {
                $name = $Matches[1]
                if ($name -eq 'IG5_RUNTIME_ROOT') {
                    if ($existingRuntime) { throw 'Duplicate Codex IG5_RUNTIME_ROOT.' }
                    $existingRuntime = $trimmed
                    continue
                }
                if ($request.managedEnv.ContainsKey($name) -or $trimmed -cnotmatch ('^' + $managedKey + '[ \t]*(["''])([a-z-]+)\2[ \t]*(?:#.*)?$')) {
                    throw "Cannot safely merge Codex $name. Check for duplicate or malformed settings."
                }
                $request.managedEnv[$name] = $Matches[3]
            } elseif (-not $inEnv -and $trimmed) { $custom += $trimmed }
        }
    }
    $prefs = Get-IG5McpUpdate $request
    $entries = @("IG5_TOOLSET = `"$($prefs.toolset)`"", "IG5_APPROVAL_POLICY = `"$($prefs.approvalPolicy)`"")
    if ($existingRuntime -and -not $RuntimeExplicit) { $entries += $existingRuntime }
    elseif ($ResolvedRuntime) { $entries += "IG5_RUNTIME_ROOT = `"$($ResolvedRuntime.Replace('\', '/'))`"" }
    $settings = @('command = "node"', "args = $($prefs.args)")
    if (-not $envTable) {
        $settings += 'env = { ' + (($entries + $custom) -join ', ') + ' }'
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
    $plan = $plans['antigravity']
    $update = $plan.update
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

    Set-IG5ConfigText $AgyJsonPath $plan.original $update.config
    Set-IG5ConfigText $BindingPath $plan.oldBinding $update.binding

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

    Write-Host "[OK] Antigravity plugin (toolset=$($update.toolset), approval=$($update.approvalPolicy)) installed at: $Dest"
}

function Install-IG5Codex {
    $plan = $plans['codex']
    New-Item -ItemType Directory -Path $CodexDir -Force | Out-Null
    Set-IG5ConfigText $ConfigToml $plan.original $plan.config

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

    Write-Host "[OK] Codex MCP server & 9 IG5 skills installed in: $CodexDir"
}

function Install-IG5Claude {
    $plan = $plans['claude']
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($ClaudeJsonPath)) | Out-Null
    Set-IG5ConfigText $ClaudeJsonPath $plan.original $plan.config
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

    Write-Host "[OK] Claude Code MCP server, subagent & 9 IG5 skills configured at: $ClaudeJsonPath"
}

function Install-IG5Pi {
    $plan = $plans['pi']
    $update = $plan.update
    New-Item -ItemType Directory -Path $PiAgentDir -Force | Out-Null
    Set-IG5ConfigText $PiMcpPath $plan.original $update.config

    $ExtDest = Join-Path $PiAgentDir 'extensions'
    New-Item -ItemType Directory -Path $ExtDest -Force | Out-Null
    $SrcExt = Join-Path $RepoRoot 'hosts\pi\extensions\ig5.mjs'
    if (Test-Path -LiteralPath $SrcExt) {
        Copy-Item -LiteralPath $SrcExt -Destination (Join-Path $ExtDest 'ig5.mjs') -Force
    }
    $PiBinding = [ordered]@{
        bridgeClient   = 'pi'
        toolset        = $update.toolset
        approvalPolicy = $update.approvalPolicy
        repoRoot       = $RepoRoot.Replace('\', '/')
        runtimeRoot    = ([string]$ResolvedRuntime).Replace('\', '/')
    } | ConvertTo-Json -Depth 4
    $PiBindingPath = Join-Path $ExtDest 'ig5_source.json'
    $oldPiBinding = if (Test-Path -LiteralPath $PiBindingPath) { [IO.File]::ReadAllText($PiBindingPath, [Text.UTF8Encoding]::new($false, $true)) } else { '' }
    Set-IG5ConfigText $PiBindingPath $oldPiBinding ($PiBinding + "`n")

    $SkillsDest = Join-Path $PiAgentDir 'skills'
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

    Write-Host "[OK] Pi Coding Agent extension, MCP config & 9 IG5 skills installed in: $PiAgentDir"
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

# Plan every requested MCP update before installing skills or touching configs.
# A malformed file in a later host must not cause a partial -Targets all upgrade.
$plans = @{}
foreach ($name in @('antigravity', 'claude', 'codex', 'pi')) {
    if ($name -notin $NormalizedTargets -and 'all' -notin $NormalizedTargets) { continue }
    if ($name -eq 'codex') {
        $CodexDir = if ($CodexHome) { $CodexHome } else { Join-Path $HOME '.codex' }
        $ConfigToml = Join-Path $CodexDir 'config.toml'
        $original = if (Test-Path -LiteralPath $ConfigToml) { [IO.File]::ReadAllText($ConfigToml, [Text.UTF8Encoding]::new($false, $true)) } else { '' }
        $plans[$name] = @{ original = $original; config = (Update-IG5CodexToml $original) }
    } elseif ($name -eq 'claude') {
        $ClaudeDir = if ($ClaudeHome) { $ClaudeHome } elseif ($ClaudeConfigPath) {
            Join-Path ([IO.Path]::GetDirectoryName($ClaudeConfigPath)) '.claude'
        } else { Join-Path $HOME '.claude' }
        $ClaudeJsonPath = if ($ClaudeConfigPath) { $ClaudeConfigPath } elseif ($ClaudeHome) { Join-Path $ClaudeDir '.claude.json' } else { Join-Path $HOME '.claude.json' }
        $original = Read-IG5McpConfig $ClaudeJsonPath
        $update = Get-IG5McpUpdate @{ host = $name; config = $original }
        $plans[$name] = @{ original = $original; config = $update.config }
    } elseif ($name -eq 'pi') {
        if ('all' -in $NormalizedTargets -and -not $PiHome -and ($AntigravityPluginsDir -or $CodexHome -or $ClaudeConfigPath -or $ClaudeHome)) { continue }
        $PiAgentDir = if ($PiHome) { $PiHome } else { Join-Path $HOME '.pi\agent' }
        $PiMcpPath = Join-Path $PiAgentDir 'mcp.json'
        $original = Read-IG5McpConfig $PiMcpPath
        $update = Get-IG5McpUpdate @{ host = $name; config = $original }
        $plans[$name] = @{ original = $original; update = $update }
    } else {
        $PluginsBase = if ($AntigravityPluginsDir) { $AntigravityPluginsDir } else { Join-Path $HOME '.gemini\config\plugins' }
        $Dest = Join-Path $PluginsBase 'ig5-workbench'
        $AgyJsonPath = Join-Path $Dest 'mcp_config.json'
        $BindingPath = Join-Path $Dest 'sidecars\ig5_panel\ig5_source.json'
        $original = Read-IG5McpConfig $AgyJsonPath
        $oldBinding = Read-IG5McpConfig $BindingPath
        $update = Get-IG5McpUpdate @{ host = $name; config = $original; binding = $oldBinding }
        $plans[$name] = @{ original = $original; oldBinding = $oldBinding; update = $update }
    }
}

foreach ($t in $NormalizedTargets) {
    switch ($t) {
        'antigravity' { Install-IG5Antigravity }
        'codex'       { Install-IG5Codex }
        'claude'      { Install-IG5Claude }
        'pi'          { Install-IG5Pi }
        'dsh'         { Install-IG5Dsh }
        'all' {
            Install-IG5Antigravity
            Install-IG5Claude
            Install-IG5Codex
            if ($PiHome -or (-not $AntigravityPluginsDir -and -not $CodexHome -and -not $ClaudeConfigPath -and -not $ClaudeHome)) {
                Install-IG5Pi
            }
            if (-not $AntigravityPluginsDir -and -not $CodexHome -and -not $ClaudeConfigPath -and -not $ClaudeHome -and -not $PiHome -or $DshRoot) {
                Install-IG5Dsh
            }
        }
        default { throw "Unsupported target '$t'. Use antigravity, claude, codex, pi, dsh, or all." }
    }
}
