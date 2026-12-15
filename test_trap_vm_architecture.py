from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
program=(ROOT/'Program.cs').read_text(encoding='utf-8')
composer=(ROOT/'TrapVmComposer.cs').read_text(encoding='utf-8')

assert 'trapSource=LoadTamperSource(tamperMode)' in program
assert 'source=LuauTamper.Script+"\\n"+source' not in program
assert 'TrapVmComposer.Compose(source,trapSource' in program
assert '#if !LOT_V47' in program and 'local sabotaged=false' in program
assert 'VM47V2-R5.6 trap const alpha-renamed affine container ready' in program
assert 'root.Children[decoyCount]=trap' in composer
assert 'root.Children[decoyCount+1]=realProgram' in composer
assert 'decoyCount=RandomNumberGenerator.GetInt32(4,7)' in composer
assert 'return '+'' not in []
print('trap-vm architecture source audit: PASS')
