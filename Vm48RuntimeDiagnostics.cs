using System;
using System.Text.RegularExpressions;

namespace LuaObfuscationTech;

/// <summary>
/// Replace deliberate number-plus-nil failure triggers with stable diagnostic
/// identifiers. These checks STILL fail closed; nothing is silently bypassed.
/// This is needed because the original error text looked like the input Lua
/// performed invalid arithmetic, when it could instead be a VM invariant.
/// </summary>
internal static class Vm48RuntimeDiagnostics {
    internal static string Install(string vm) {
        int code=0;
        // Every intentionally invalid operand expression is tagged independently.
        vm=Regex.Replace(vm,
            @"pos\s*=\s*pos\s*\+\s*raw:byte\(#raw\+1\)",
            _=>"error(\"LOT_VM_E"+(++code).ToString("D3")+" : runtime invariant failed\",0)");
        vm=Regex.Replace(vm,
            @"\(pos\s*\+\s*raw:byte\(#raw\+1\)\)",
            _=>"error(\"LOT_VM_E"+(++code).ToString("D3")+" : runtime invariant failed\",0)");
        if(code<5)
            throw new InvalidOperationException("VM48 diagnostic guard insertion points changed");
        if(vm.Contains("pos+raw:byte(#raw+1)",StringComparison.Ordinal))
            throw new InvalidOperationException("VM48 opaque failure path remains");
        return vm;
    }
}
