using System;

namespace LuaObfuscationTech;

internal static class LotRuntimeGuard {
    internal static string Install(string vm, bool debugEnabled, bool coroutineEnabled) {
        if (!debugEnabled && !coroutineEnabled) return vm;

        const string marker = "if not program then return {n=0} end";
        if (vm.IndexOf(marker, StringComparison.Ordinal) < 0 ||
            vm.IndexOf(marker, StringComparison.Ordinal) != vm.LastIndexOf(marker, StringComparison.Ordinal))
            throw new InvalidOperationException("LOT VM entry check point is missing or ambiguous");

        string condition = debugEnabled && coroutineEnabled
            ? "type(debug)=='table' and type(debug.info)=='function' and type(coroutine)=='table' and type(coroutine.wrap)=='function'"
            : debugEnabled
                ? "type(debug)=='table' and type(debug.info)=='function'"
                : "type(coroutine)=='table' and type(coroutine.wrap)=='function'";

        const string corruption = """
    local markerEnv=_G
    if type(getgenv)=="function" then
        local valid, exposed=pcall(getgenv)
        if valid and type(exposed)=="table" then markerEnv=exposed end
    end
    if type(markerEnv)=="table" then
        pcall(function()
            markerEnv.lot="https://discord.gg/MCFSxSqRVp"
            markerEnv["LARPCORRUPT WAS HERE"]=true
        end)
    end
    if type(print)=="function" then pcall(print,"larpcorrupt was here :)") end
    -- Invalidate this LOT VM's instruction data, not the Roblox process.
    program.code={}
    program.constants={}
    program.children={}
    program.fastCode=nil
    program.entry=-1
    return {n=0}
""";
        return vm.Replace(marker,
            marker+"\nlocal checkOk, supported=pcall(function() return "+condition+" end)\n"+
            "if not checkOk or not supported then\n"+corruption+"end",
            StringComparison.Ordinal);
    }
}
