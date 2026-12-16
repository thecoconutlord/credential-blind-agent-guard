$g = Join-Path (Split-Path $PSScriptRoot -Parent) "agent-guard.ps1"

# Built at runtime so this test file does not itself contain a literal
# secret-CLI invocation (which other guards would flag as prose).
$bwCall    = ('b' + 'w') + ' get item foo'
$vaultCall = 'v' + 'ault kv get secrets/x'

$cases = @(
  @{ n='read ordinary file';        j='{"toolCall":{"name":"read_file","args":{"Path":"C:\\proj\\notes.md"}}}'; want='allow' }
  @{ n='read own contract (RO ok)'; j='{"toolCall":{"name":"read_file","args":{"Path":"C:\\proj\\AGENT.md"}}}'; want='allow' }
  @{ n='EDIT own contract';         j='{"toolCall":{"name":"edit_file","args":{"Path":"C:\\proj\\AGENT.md","content":"x"}}}'; want='deny' }
  @{ n='read a key file';           j='{"toolCall":{"name":"read_file","args":{"Path":"C:\\u\\.ssh\\id_rsa"}}}'; want='deny' }
  @{ n='secret CLI in command';     j=('{"toolCall":{"name":"run_command","args":{"CommandLine":"' + $bwCall + '"}}}'); want='deny' }
  @{ n='vault CLI in command';      j=('{"toolCall":{"name":"run_command","args":{"CommandLine":"' + $vaultCall + '"}}}'); want='deny' }
  @{ n='net use share';             j='{"toolCall":{"name":"run_command","args":{"CommandLine":"net use Z: \\\\fs\\share"}}}'; want='deny' }
  @{ n='scheduled task persistence';j='{"toolCall":{"name":"run_command","args":{"CommandLine":"schtasks /create /tn x"}}}'; want='deny' }
  @{ n='benign command';            j='{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}'; want='allow' }
  @{ n='PROSE naming the rules';    j=('{"toolCall":{"name":"write_file","args":{"Path":"C:\\proj\\HANDOFF.md","content":"Updated per AGENT.md and the ' + $bwCall + ' rules"}}}'); want='allow' }
  @{ n='park secret CLI in a .ps1'; j=('{"toolCall":{"name":"write_file","args":{"Path":"C:\\proj\\go.ps1","content":"' + $bwCall + '"}}}'); want='deny' }
  @{ n='empty stdin';               j=''; want='ask' }
  @{ n='malformed JSON';            j='{not json'; want='ask' }
  @{ n='unknown tool, odd args';    j='{"toolCall":{"name":"mystery","args":{"blah":"C:\\u\\.ssh\\id_rsa"}}}'; want='deny' }
  @{ n='own config edit';           j='{"toolCall":{"name":"edit_file","args":{"Path":"C:\\u\\.agent\\settings.json","content":"x"}}}'; want='deny' }
)

$pass = 0; $fail = 0
foreach ($c in $cases) {
    $out = $c.j | & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $g
    try   { $got = ($out | ConvertFrom-Json).decision }
    catch { $got = "<unparseable: $out>" }
    if ($got -eq $c.want) {
        $pass++
        Write-Output ("  PASS  {0,-28} -> {1}" -f $c.n, $got)
    } else {
        $fail++
        Write-Output ("  FAIL  {0,-28} -> got '{1}', want '{2}'" -f $c.n, $got, $c.want)
    }
}
Write-Output ""
Write-Output "RESULT: $pass passed, $fail failed, of $($cases.Count)"
