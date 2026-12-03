# Records the Acme Insurance ad voiceover with the built-in Windows voices.
# Output: a "voice" folder next to this script with one WAV per line.
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $dir 'voice'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try {
  Add-Type -AssemblyName System.Speech
  $s = New-Object System.Speech.Synthesis.SpeechSynthesizer
  $voices = @($s.GetInstalledVoices() | Where-Object { $_.Enabled } | ForEach-Object { $_.VoiceInfo })
  $voices | ForEach-Object { '{0} | {1} | {2}' -f $_.Name, $_.Gender, $_.Culture } | Set-Content (Join-Path $out 'voices.txt')
  function Find-Voice($part) { ($voices | Where-Object { $_.Name -like "*$part*" } | Select-Object -First 1).Name }
  $david = Find-Voice 'David'; $mark = Find-Voice 'Mark'; $zira = Find-Voice 'Zira'
  if ($david -and $mark) { $narrator = $david; $investor = $mark }
  elseif ($zira -and $david) { $narrator = $zira; $investor = $david }
  else {
    $narrator = $voices[0].Name
    $male = $voices | Where-Object { $_.Gender -eq 'Male' -and $_.Name -ne $narrator } | Select-Object -First 1
    if ($male) { $investor = $male.Name } elseif ($voices.Count -gt 1) { $investor = $voices[1].Name } else { $investor = $narrator }
  }
  $lines = @(
    @{ Id = '01'; V = 'n'; R = 0; T = 'Acme Insurance. Reliability you can count on.' },
    @{ Id = '02'; V = 'n'; R = 1; T = 'Some companies promise reliability. Acme Insurance proves it.' },
    @{ Id = '03'; V = 'n'; R = 1; T = 'So reliable, the big money is paying attention.' },
    @{ Id = '04'; V = 'n'; R = 1; T = 'Breaking news!' },
    @{ Id = '05'; V = 'n'; R = 1; T = 'Billionaire investor Marcus Hale has just made a very generous investment of ten million dollars, into Acme Insurance.' },
    @{ Id = '06'; V = 'i'; R = 0; T = 'When I invest, I look for one thing: reliability. Acme Insurance has it.' },
    @{ Id = '07'; V = 'n'; R = 1; T = 'So now, everyone is asking. What will Acme Insurance do with ten million dollars?' },
    @{ Id = '08'; V = 'n'; R = 1; T = 'The whole world is waiting to find out.' },
    @{ Id = '09'; V = 'n'; R = 1; T = 'Be the first to find out what happens next. Visit our website.' },
    @{ Id = '10'; V = 'n'; R = 1; T = 'Stay tuned. Big things are coming.' }
  )
  $fmt = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(44100, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono)
  foreach ($l in $lines) {
    if ($l.V -eq 'i') { $s.SelectVoice($investor) } else { $s.SelectVoice($narrator) }
    $s.Rate = $l.R
    $s.SetOutputToWaveFile((Join-Path $out ($l.Id + '.wav')), $fmt)
    $s.Speak($l.T)
    $s.SetOutputToNull()
  }
  $s.Dispose()
  "narrator=$narrator`r`ninvestor=$investor" | Set-Content (Join-Path $out 'done.txt')
} catch {
  $_ | Out-String | Set-Content (Join-Path $out 'error.txt')
}
