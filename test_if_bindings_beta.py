from pathlib import Path
import re

root=Path(__file__).resolve().parent.parent
emitter=(root/'VmEmitter.cs').read_text(encoding='utf8')
program=(root/'Program.cs').read_text(encoding='utf8')

assert '--if-bindings' in program
assert 'ifBindingMode="off"' in program
assert 'ifBindingMode is not ("off" or "local" or "const")' in program
assert 'requires compact Roblox Luau output' in program
assert 'requires LOT v4.7 Luau' in emitter
assert '"if "+ifBindingMode+" "+bound+"="+table+' in emitter
assert '" then return "+bound+":"+entry+"()(...);end"' in emitter
assert 'return("+table+"):"+entry+"()(...);' in emitter
assert 'NewName(seen)' in emitter
assert 'Renamer.Rename(vm)' in program
assert 'ifBindingMode);' in program
print('R5.6 optional if local/const emitter wiring: PASS')

assert 'bool forceRubis=false;string ifBindingMode="off";' in program
assert 'VM47V2-R5.6 trap const alpha-renamed affine container ready' in program
