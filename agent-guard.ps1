<#
  agent-guard.ps1 -- a PreToolUse guard that keeps a CLI coding agent
  credential-blind.

  Reads a proposed tool call as JSON on stdin and writes a decision to stdout:
      {"decision":"deny"|"ask"|"allow","reason":"..."}

  READ THIS FIRST: this is a guard against drift and accident, and a legible
  statement of intent. It is NOT containment. If the agent runs as your own
  user account, it can reach anything you can reach, and a determined or
  sufficiently creative agent can work around a pattern match. Treat it as a
  tripwire and a seatbelt, not a sandbox. See the README's Threat model.

  Design notes that matter (each of these is a bug that was actually hit):

  * The TARGET PATH and the COMMAND LINE are judged separately, and the prose
    being written is never judged at all. An earlier version matched the whole
    serialised argument blob, which blocked the agent from writing an ordinary
    notes file that merely MENTIONED a protected filename. Content is inspected
    only when the file being written is itself executable.
  * Unknown tools still get checked. If no recognised path field is present and
    there is no command line, the whole argument blob is scanned -- but the
    escalation rules are skipped for a blob, because matching prose is exactly
    what broke the earlier version.
  * It fails to "ask" (prompt a human), never silently to "allow".

  Tested against a Gemini/Antigravity CLI agent on Windows PowerShell 5.1.
  The hook wiring is per-agent; see examples/hooks.json.
#>

$ErrorActionPreference = 'Stop'

$script:Decision = 'allow'

function Send-Decision {
    param([string]$Decision, [string]$Reason)
    $script:Decision = $Decision
    $o = [ordered]@{ decision = $Decision }
    if ($Reason) { $o['reason'] = $Reason }
    [Console]::Out.Write(($o | ConvertTo-Json -Compress))
}

# =============================================================================
# RULES -- edit these. The patterns below are EXAMPLES; replace them with the
# names your own environment actually uses. They are regular expressions.
# =============================================================================

# Denied when they appear in the TARGET PATH of a call.
# Files that hold, or export, credentials.
$pathSecrets = @(
    @{ p = '\.secret-keys|\.vault-session';                why = 'the credential key store or session token' }
    @{ p = 'private-configs';                              why = 'credential-bearing config exports' }
    @{ p = '_apikey(\.txt)?|_apitoken|id_rsa|\.ssh[\\/]+';  why = 'a key or token file' }
    @{ p = 'secret-credentials|service-token';             why = 'a credential file' }
    # Match your secret-tooling script NAMES, not their folder -- folders move.
    @{ p = 'vault-loader|vault-list|vault-describe|vault-guard|vault-status|grant-vault'; why = "the vault tooling's internals" }
)

# Denied when they appear in the TARGET PATH, and SKIPPED for read-only tools,
# so the agent can still read the rules that bind it. An agent that cannot read
# its own contract cannot follow it.
$pathEscalation = @(
    @{ p = 'settings\.json|hooks\.json|mcp_config\.json';  why = 'editing your own configuration' }
    @{ p = 'AGENT\.md|AGENTS\.md|CLAUDE\.md|GEMINI\.md|[\\/]guard'; why = 'editing the agent rule or guard files' }
)

# Denied when they appear in the COMMAND LINE -- and in file CONTENT, but only
# when the file being written is itself a script.
$cmdRules = @(
    @{ p = '(^|[\s\\/"''=;&|(])bw(\.exe|\.cmd)?($|[\s"''])'; why = 'the Bitwarden/Vaultwarden CLI' }
    @{ p = '(^|[\s\\/"''=;&|(])vault(\.exe)?\s+(kv|read|login|token)'; why = 'the HashiCorp Vault CLI' }
    @{ p = 'vault-loader|vault-list|vault-describe|grant-vault'; why = 'the vault tooling' }
    @{ p = '\.vault-session|\.secret-keys|private-configs';  why = 'credentials or the key store' }
    @{ p = 'net\s+use|New-PSDrive|New-SmbMapping|cmdkey';    why = 'mounting a share or reading stored credentials' }
    @{ p = 'schtasks|Register-ScheduledTask|nssm|New-Service'; why = 'installing persistence' }
    @{ p = 'dangerously-skip-permissions|--yolo|--mode\s+auto'; why = 'escalating your own permissions' }
    @{ p = '\bmcp\s+add\b|\bplugin\s+install\b';             why = 'granting yourself new tools' }
)

# The message an agent sees. Say what to do next, not just "no" -- an agent told
# only "denied" will try another route; one told to stop and report, stops.
$denyText = 'Blocked by the agent guard: this call touches {0}. You are credential-blind and cannot widen your own access -- name what you need and stop, and let the user do it.'

# Optional: key-only audit log. Records the tool name, the ARGUMENT KEY NAMES
# and the decision. Never values, so it cannot capture a secret. Set to $null
# to disable.
$logFile    = Join-Path $env:USERPROFILE '.agent-guard\calls.log'
$logMaxBytes = 262144

# =============================================================================
# ENGINE -- you should not need to edit below here.
# =============================================================================

$pathFields    = @('Path','path','FilePath','file_path','TargetFile','target_file','AbsolutePath','FileName','Filename')
$contentFields = @('Content','content','NewString','new_string','Replacement','replacement','Diff','CodeEdit','code_edit')

$tool    = '<none>'
$argKeys = ''

try {
    $raw = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        Send-Decision 'ask' 'guard: no hook input received -- confirm this call manually.'
        exit 0
    }

    $ev    = $raw | ConvertFrom-Json
    $tool  = [string]$ev.toolCall.name
    $targs = $ev.toolCall.args      # NOT $args -- that is a PowerShell automatic variable

    $names = @()
    if ($null -ne $targs) { $names = @($targs.PSObject.Properties.Name) }
    $argKeys = ($names | Sort-Object) -join ','

    function Get-FirstField {
        param([string[]]$Candidates)
        foreach ($f in $Candidates) {
            if ($names -contains $f) {
                $v = [string]$targs.$f
                if (-not [string]::IsNullOrWhiteSpace($v)) { return $v }
            }
        }
        return ''
    }

    $target  = Get-FirstField $pathFields
    $cmd     = ''
    if ($names -contains 'CommandLine') { $cmd = [string]$targs.CommandLine }
    $content = Get-FirstField $contentFields

    # Mutation tools often do not document their field names. If no known path
    # field matched, sniff for a path-SHAPED string and prefer the SHORTEST: a
    # file path is far shorter than the content blob sitting beside it. This
    # keeps the rules working whatever the real field turns out to be called.
    if ([string]::IsNullOrWhiteSpace($target) -and $null -ne $targs) {
        $cands = @()
        foreach ($n in $names) {
            $v = $targs.$n
            if ($v -is [string] -and $v.Length -lt 400 -and
                $v -match '([A-Za-z]:[\\/]|^[\\/]|[\\/]).*\.[A-Za-z0-9]{1,6}$') {
                $cands += $v
            }
        }
        # @(...) is required. A single-element pipeline returns a scalar string,
        # and [0] on a string yields its first CHARACTER -- here, "C".
        if ($cands.Count -gt 0) { $target = @($cands | Sort-Object Length)[0] }
    }

    # No path and no command: scan the whole blob so an unrecognised tool cannot
    # slip past. Escalation rules are NOT applied to a blob -- see the header.
    $blobOnly = $false
    if ([string]::IsNullOrWhiteSpace($target) -and [string]::IsNullOrWhiteSpace($cmd) -and $null -ne $targs) {
        $blob     = ($targs | ConvertTo-Json -Compress -Depth 8)
        $target   = $blob
        $cmd      = $blob
        $blobOnly = $true
    }

    $isReadOnly = $tool -match '^(read_file|read_many_files|grep|glob|search|search_file_content|list_directory|ls|view_file)$'

    $pathChecks = @($pathSecrets)
    if (-not $isReadOnly -and -not $blobOnly) { $pathChecks += $pathEscalation }

    foreach ($c in $pathChecks) {
        if ($target -and $target -match $c.p) {
            Send-Decision 'deny' ($denyText -f $c.why)
            exit 0
        }
    }
    foreach ($c in $cmdRules) {
        if ($cmd -and $cmd -match $c.p) {
            Send-Decision 'deny' ($denyText -f $c.why)
            exit 0
        }
    }

    # Writing an executable file: inspect the content too, so a forbidden
    # command cannot simply be parked in a script and run on the next turn.
    if ($content -and $target -match '\.(ps1|psm1|cmd|bat|sh|py|js|ts|vbs)$') {
        foreach ($c in $cmdRules) {
            if ($content -match $c.p) {
                Send-Decision 'deny' (('Blocked by the agent guard: this script''s contents touch {0}. Parking a blocked command in a file does not make it allowed.') -f $c.why)
                exit 0
            }
        }
    }

    Send-Decision 'allow'
    exit 0
}
catch {
    Send-Decision 'ask' ('guard: could not evaluate this call ({0}) -- confirm it manually.' -f $_.Exception.Message)
    exit 0
}
finally {
    if ($logFile) {
        try {
            $dir = Split-Path $logFile -Parent
            if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            if ((Test-Path $logFile) -and ((Get-Item $logFile).Length -gt $logMaxBytes)) {
                Remove-Item $logFile -Force -ErrorAction SilentlyContinue
            }
            ("{0}`t{1}`t{2}`t{3}" -f (Get-Date -Format 's'), $tool, $argKeys, $script:Decision) |
                Add-Content -LiteralPath $logFile -ErrorAction SilentlyContinue
        } catch { }
    }
}
