using System;

namespace LuaObfuscationTech;

// VM48 R6: three independently serialized per-prototype value-storage
// implementations. They share op semantics but not stack representation.
// Family 0 is a conventional indexed stack. Family 1 stores TOS in an
// accumulator (register cache), family 2 uses interleaved banked storage.
internal static class Vm48StorageFamilies {
    internal static string Install(string vm) {
        const string oldCode="""
        local stack,sp,pc={},0,p.entry
        local function push(v) sp=sp+1;stack[sp]=v end
        local function pop() local v=stack[sp];stack[sp]=nil;sp=sp-1;return v end
""";
        const string newCode="""
        local stack,sp,pc={},0,p.entry
        local push,pop,peek
        local family=p.storageFamily or 0
        if family==1 then
            local accumulator=nil
            push=function(v)
                if sp>0 then stack[sp]=accumulator end
                sp=sp+1
                accumulator=v
            end
            peek=function() return accumulator end
            pop=function()
                local v=accumulator
                if sp>1 then
                    accumulator=stack[sp-1]
                    stack[sp-1]=nil
                else
                    accumulator=nil
                end
                sp=sp-1
                return v
            end
        elseif family==2 then
            local even={}
            push=function(v)
                sp=sp+1
                if sp%2==0 then even[sp/2]=v else stack[(sp+1)/2]=v end
            end
            peek=function()
                if sp%2==0 then return even[sp/2] end
                return stack[(sp+1)/2]
            end
            pop=function()
                local v
                if sp%2==0 then
                    v=even[sp/2]
                    even[sp/2]=nil
                else
                    v=stack[(sp+1)/2]
                    stack[(sp+1)/2]=nil
                end
                sp=sp-1
                return v
            end
        else
            push=function(v) sp=sp+1;stack[sp]=v end
            peek=function() return stack[sp] end
            pop=function() local v=stack[sp];stack[sp]=nil;sp=sp-1;return v end
        end
""";
        if(!vm.Contains(oldCode,StringComparison.Ordinal))
            throw new InvalidOperationException("VM48 R6 storage-family template missing");
        // Dup and IterNext previously read stack[sp] directly, which is wrong
        // for the accumulator and banked storage families (R6). Both must use
        // the storage-family-aware top-of-stack accessor.
        const string dup="push(stack[sp])";
        const string iter="local it=stack[sp]";
        if(!vm.Contains(dup,StringComparison.Ordinal) ||
           !vm.Contains(iter,StringComparison.Ordinal))
            throw new InvalidOperationException("VM48 R6 stack consumer patch points missing");
        vm=vm.Replace(oldCode,newCode,StringComparison.Ordinal);
        vm=vm.Replace(dup,"push(peek())",StringComparison.Ordinal);
        vm=vm.Replace(iter,"local it=peek()",StringComparison.Ordinal);
        return vm;
    }
}
