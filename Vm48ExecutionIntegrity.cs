using System;

namespace LuaObfuscationTech;

// V48-only VM execution integrity. Every decoded physical instruction is
// verified immediately before executing, including both optimized dispatch
// modes. The R5 signature is reversible by design; it detects changes, but
// cannot claim tamper-proof client-side execution.
internal static class Vm48ExecutionIntegrity {
    internal static string Install(string vm) {
        const string init="        local engine={handlers={}}";
        const string guard="""
        local function verifyInstruction(offset)
            local row=p.code[offset]
            if row==nil then return false end
            local salt=p.integritySalt
            local sig=p.integrity[offset]
            if salt==nil or sig==nil then return false end
            local a=(row[1]%253)
            local b=(row[2]%253)
            local c=(row[3]%253)
            local k=salt%253
            local n=(offset+1)%253
            local family=salt%3
            local expected
            if family==1 then
                expected=(a*19+b*113+c*47+k*7+n*31)%253
            elseif family==2 then
                expected=(a*83+b*23+c*59+k*17+n*11)%253
            else
                expected=(a*37+b*71+c*101+k*5+n*13)%253
            end
            expected=(expected+k+((offset+1)*17)%253)%253
            if expected~=sig then return false end
            local limit=p.instructionCount
            if limit and (row[1]<0 or row[1]>limit) then return false end
            return true
        end
""";
        if(!vm.Contains(init,StringComparison.Ordinal))
            throw new InvalidOperationException("R5 runtime guard placement missing");
        vm=vm.Replace(init,init+"\n"+guard,StringComparison.Ordinal);
        const string fast="""
            while true do
                local ins=fastHandlers[pc] or (pos+raw:byte(#raw+1))
""";
        const string fastGuard="""
            while true do
                if not verifyInstruction(pc) then return {n=0} end
                local ins=fastHandlers[pc] or (pos+raw:byte(#raw+1))
""";
        if(!vm.Contains(fast,StringComparison.Ordinal))
            throw new InvalidOperationException("R5 fast-dispatch guard patch point missing");
        vm=vm.Replace(fast,fastGuard,StringComparison.Ordinal);
        const string regular="""
            while true do
                pc,op,arg=engine:@NEXT_METHOD@(pc)
""";
        const string regularGuard="""
            while true do
                if not verifyInstruction(pc) then return {n=0} end
                pc,op,arg=engine:@NEXT_METHOD@(pc)
""";
        if(!vm.Contains(regular,StringComparison.Ordinal))
            throw new InvalidOperationException("R5 macro-dispatch guard patch point missing");
        vm=vm.Replace(regular,regularGuard,StringComparison.Ordinal);
        const string flattened="""
            if phase<@STATE_BOUNDARY@ then
                if phase~=@FETCH_STATE@ then pos=pos+raw:byte(#raw+1) end
                pc,op,arg=engine:@NEXT_METHOD@(pc)
""";
        const string flattenedGuard="""
            if phase<@STATE_BOUNDARY@ then
                if phase~=@FETCH_STATE@ then pos=pos+raw:byte(#raw+1) end
                if not verifyInstruction(pc) then return {n=0} end
                pc,op,arg=engine:@NEXT_METHOD@(pc)
""";
        if(!vm.Contains(flattened,StringComparison.Ordinal))
            throw new InvalidOperationException("R5 flattened-dispatch guard patch point missing");
        vm=vm.Replace(flattened,flattenedGuard,StringComparison.Ordinal);
        return vm;
    }
}
