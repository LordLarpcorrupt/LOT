using System;

namespace LuaObfuscationTech;

// V48: a numeric constant encodes lexical (depth, slot). Declarations still
// use the raw numeric slot; references directly address the captured frame.
// Externals are intentionally left as strings to preserve Roblox globals.
internal static class Vm48LexicalDepth {
    internal static string Install(string vm) {
        const string before="""
    local function find(scope,name)
        while scope do
            local cell=scope.vars[name]
            if cell~=nil then return cell end
            scope=scope.parent
        end
        return nil
    end
""";
        const string after="""
    local function find(scope,name)
        if type(name)=="number" then
            local depth=math.floor(name/2147483648)
            local slot=name%2147483648
            local frame=scope
            for _=1,depth do
                if not frame then return nil end
                frame=frame.parent
            end
            return frame and frame.vars[slot] or nil
        end
        while scope do
            local cell=scope.vars[name]
            if cell~=nil then return cell end
            scope=scope.parent
        end
        return nil
    end
""";
        if(!vm.Contains(before,StringComparison.Ordinal))
            throw new InvalidOperationException("R6 lexical depth template missing");
        return vm.Replace(before,after,StringComparison.Ordinal);
    }
}
