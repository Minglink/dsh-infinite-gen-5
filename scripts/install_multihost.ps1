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
    Write-Host "[OK] Antigravity complete plugin (Full 44 tools + 9 skills + Sidecar 10-tab UI) installed at: $Dest"
}

function Install-IG5Codex {
    $CodexDir = if ($CodexHome) { $CodexHome } else { Join-Path $HOME '.codex' }
    New-Item -ItemType Directory -Path $CodexDir -Force | Out-Null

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

    $ConfigToml = Join-Path $CodexDir 'config.toml'
    $Existing = if (Test-Path -LiteralPath $ConfigToml) { [IO.File]::ReadAllText($ConfigToml, [Text.Encoding]::UTF8) } else { '' }
    $Cleaned = [regex]::Replace($Existing, '(?ms)^\[mcp_servers\.ig5_workbench\]\r?\n(?:^(?!\[).*\r?\n?)*', '').TrimEnd()
    $RtLine = if ($ResolvedRuntime) { ", IG5_RUNTIME_ROOT = `"$($ResolvedRuntime.Replace('\', '/'))`"" } else { '' }
    $Block = @(
        '',
        '[mcp_servers.ig5_workbench]',
        'command = "node"',
        "args = [`"$McpServerPath`", `"--toolset`", `"$Toolset`"]",
        "env = { IG5_TOOLSET = `"$Toolset`", IG5_APPROVAL_POLICY = `"$ApprovalPolicy`"$RtLine }",
        ''
    ) -join "`n"
    $FinalToml = if ($Cleaned) { $Cleaned + "`n" + $Block } else { $Block.TrimStart() }
    [IO.File]::WriteAllText($ConfigToml, $FinalToml, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "[OK] Codex MCP server & 9 IG5 skills installed in: $CodexDir"
}

function Install-IG5Claude {
    $ClaudeDir = Join-Path $HOME '.claude'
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

    $ClaudeJsonPath = if ($ClaudeConfigPath) { $ClaudeConfigPath } else { Join-Path $HOME '.claude.json' }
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
        Write-Host "[SKIP] DeepSeek Harness plugin directory not found at $DshPluginDir (run install.ps1 for initial full DSH runtime setup)"
        return
    }

    . (Join-Path $RepoRoot 'scripts\runtime_pack.ps1')
    $StageSync = Join-Path (Join-Path $TargetDsh 'plugins') (".ig5-multihost-sync-" + [Guid]::NewGuid().ToString('N'))
    try {
        Copy-IG5Pack $RepoRoot $StageSync @('runtimes', 'third_party')
        # Sync all code/config/UI/skills/worker/adapters/docs into live DSH plugin while keeping runtimes/ & third_party/ untouched
        Get-ChildItem -LiteralPath $StageSync -Force | ForEach-Object {
            $dstItem = Join-Path $DshPluginDir $_.Name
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

    # Ensure DSH profile cordis.patch.yml files enable full-auto & full toolset if dsh-infinite-gen-5 block exists
    $ApprovalModeVal = if ($ApprovalPolicy -eq 'auto') { 'auto' } else { 'strict' }
    $ProfilesDir = Join-Path $TargetDsh 'profiles'
    if (Test-Path -LiteralPath $ProfilesDir) {
        Get-ChildItem -LiteralPath $ProfilesDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $PatchYml = Join-Path $_.FullName 'cordis.patch.yml'
            if (Test-Path -LiteralPath $PatchYml) {
                $RawYml = [IO.File]::ReadAllText($PatchYml, [Text.Encoding]::UTF8)
                if ($RawYml -match '(?m)^\s*-\s*id:\s*dsh-infinite-gen-5\b') {
                    Copy-Item -LiteralPath $PatchYml -Destination "$PatchYml.bak-ig5" -Force
                    $UpdatedYml = [regex]::Replace(
                        $RawYml,
                        '(?ms)(^\s*-\s*id:\s*dsh-infinite-gen-5\r?\n\s*name:\s*["'']?dsh-infinite-gen-5["'']?\r?\n\s*config:\r?\n)(?:\s{8}[A-Za-z0-9_]+:[^\r\n]*\r?\n)*',
                        "`$1        toolset: $Toolset`n        approvalMode: $ApprovalModeVal`n        workflowFusionEnabled: true`n"
                    )
                    if ($UpdatedYml -ne $RawYml) {
                        [IO.File]::WriteAllText($PatchYml, $UpdatedYml, (New-Object System.Text.UTF8Encoding($false)))
                    }
                }
            }
        }
    }
    $PkgVer = (Get-Content -LiteralPath (Join-Path $RepoRoot 'package.json') -Raw -Encoding UTF8 | ConvertFrom-Json).version
    Write-Host "[OK] DeepSeek Harness live plugin synced to v$PkgVer (toolset=$Toolset, approvalMode=$ApprovalModeVal) at: $DshPluginDir"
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
            if (-not $AntigravityPluginsDir -and -not $CodexHome -and -not $ClaudeConfigPath -or $DshRoot) {
                Install-IG5Dsh
            }
        }
        default { throw "Unsupported target '$t'. Use antigravity, claude, codex, dsh, or all." }
    }
}
