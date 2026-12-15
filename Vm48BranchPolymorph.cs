using System;
using System.Collections.Generic;
using System.Security.Cryptography;

#if LOT_V48
namespace LuaObfuscationTech;

// VM48 R6: control-flow IR substitutions. Rewrites control transfers using
// alternative equivalent stack instruction sequences, with atomic relocation
// of every jump/iterator target. Does not modify Lua API calls or globals.
internal static class Vm48BranchPolymorph {
    internal static int Apply(Proto root,string level) {
        int count=ApplyOne(root,level);
        foreach(var child in root.Children)count+=Apply(child,level);
        return count;
    }
    private static Op? ImmediateToBinary(Op op) => op switch {
        Op.KAdd=>Op.Add, Op.KSub=>Op.Sub, Op.KMul=>Op.Mul,
        Op.KDiv=>Op.Div, Op.KMod=>Op.Mod, Op.KPow=>Op.Pow,
        Op.KIDiv=>Op.IDiv, Op.KCat=>Op.Cat, Op.KEq=>Op.Eq,
        Op.KNe=>Op.Ne, Op.KLt=>Op.Lt, Op.KLe=>Op.Le,
        Op.KGt=>Op.Gt, Op.KGe=>Op.Ge, _=>null
    };
    private static int ApplyOne(Proto proto,string level) {
        if(level=="off" || proto.Code.Count<5)return 0;
        int chance=level switch {"light"=>30,"normal"=>60,"heavy"=>95,_=>throw new ArgumentException("Unknown level",nameof(level))};
        var old=proto.Code.ToArray();
        var result=new List<Ins>(old.Length*2);
        var map=new int[old.Length];
        var patches=new List<(int Position,int Target)>();
        int mutated=0;
        for(int i=0;i<old.Length;i++) {
            map[i]=result.Count;
            var ins=old[i];
            bool alter=RandomNumberGenerator.GetInt32(100)<chance;
            if(alter && ins.Op==Op.JTrue) {
                result.Add(new Ins(Op.Not));
                patches.Add((result.Count,ins.A));
                result.Add(new Ins(Op.JFalse,ins.A));mutated++;
            } else if(alter && ins.Op==Op.JFalse) {
                result.Add(new Ins(Op.Not));
                patches.Add((result.Count,ins.A));
                result.Add(new Ins(Op.JTrue,ins.A));mutated++;
            } else if(alter && ImmediateToBinary(ins.Op) is Op binary) {
                // V4.7 constant-fused operators also have stack-based forms.
                // Re-express them per build while preserving their operand order.
                result.Add(new Ins(Op.K,ins.A));
                result.Add(new Ins(binary));mutated++;
            } else if(alter && ins.Op==Op.Jump) {
                result.Add(new Ins(Op.True));
                patches.Add((result.Count,ins.A));
                result.Add(new Ins(Op.JTrue,ins.A));mutated++;
            } else {
                if(ins.Op is Op.JTrue or Op.JFalse or Op.Jump or Op.IterNext)
                    patches.Add((result.Count,ins.A));
                result.Add(ins);
            }
        }
        foreach(var (position,target) in patches) {
            if(target<0 || target>=old.Length)throw new InvalidOperationException("R6 branch target outside IR");
            result[position]=result[position] with {A=map[target]};
        }
        proto.Code.Clear();proto.Code.AddRange(result);
        return mutated;
    }
}

#endif
