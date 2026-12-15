using System.Security.Cryptography;

namespace LuaObfuscationTech;

// LOT 4.8 IR control-flow layout diversification. Blocks are emitted in a
// randomized physical order with explicit fallthrough edges, rather than
// relying on source-order execution. Branch operands are remapped atomically.
// This is independent of the later per-prototype instruction shuffle.
internal static class ControlFlowFlattener {
    internal static int Apply(Proto root,string mode) {
        if(mode is not ("off" or "light" or "normal" or "heavy"))
            throw new ArgumentException("Unknown CFF mode",nameof(mode));
        if(mode=="off")return 0;
        int result=ApplyOne(root,mode);
        foreach(var child in root.Children)result+=Apply(child,mode);
        return result;
    }

    private sealed record Block(int Start,int End);
    private static bool IsBranch(Op op)=>op is Op.Jump or Op.JTrue or Op.JFalse or Op.IterNext;
    private static bool IsTerminal(Op op)=>op is Op.Jump or Op.Ret;

    private static int ApplyOne(Proto proto,string mode) {
        var old=proto.Code.ToArray();
        if(old.Length<10)return 0;
        var starts=new SortedSet<int>{0};
        for(int index=0;index<old.Length;index++) {
            var ins=old[index];
            if(IsBranch(ins.Op)) {
                if(ins.A<0 || ins.A>=old.Length)
                    throw new InvalidOperationException("CFF branch target out of range");
                starts.Add(ins.A);
            }
            if((IsBranch(ins.Op)||ins.Op==Op.Ret) && index+1<old.Length)
                starts.Add(index+1);
        }
        var offsets=starts.ToArray();
        if(offsets.Length<3)return 0;
        var blocks=new List<Block>(offsets.Length);
        for(int index=0;index<offsets.Length;index++)
            blocks.Add(new Block(offsets[index],index+1<offsets.Length?offsets[index+1]:old.Length));

        int proportion=mode switch {"light"=>30,"heavy"=>100,_=>70};
        if(RandomNumberGenerator.GetInt32(100)>=proportion)return 0;
        // Keep entry block first. All later blocks have explicit control edges.
        var order=Enumerable.Range(1,blocks.Count-1).ToArray();
        for(int index=order.Length-1;index>0;index--) {
            int other=RandomNumberGenerator.GetInt32(index+1);
            (order[index],order[other])=(order[other],order[index]);
        }
        // Guarantee a different basic-block layout, even on unlucky shuffles.
        if(order.Length>1 && order.SequenceEqual(Enumerable.Range(1,blocks.Count-1)))
            (order[0],order[1])=(order[1],order[0]);
        var result=new List<Ins>(old.Length+blocks.Count);
        var remap=new int[old.Length];
        var targets=new List<(int Position,int Original)>();
        var orderedBlocks=new[]{0}.Concat(order);
        foreach(int bi in orderedBlocks) {
            var block=blocks[bi];
            for(int source=block.Start;source<block.End;source++) {
                remap[source]=result.Count;
                var ins=old[source];
                if(IsBranch(ins.Op))targets.Add((result.Count,ins.A));
                result.Add(ins);
            }
            var last=old[block.End-1].Op;
            if(!IsTerminal(last) && block.End<old.Length) {
                // Preserve original fallthrough even though physical blocks move.
                targets.Add((result.Count,block.End));
                result.Add(new Ins(Op.Jump,block.End));
            }
        }
        foreach(var (position,target) in targets)
            result[position]=result[position] with {A=remap[target]};
        proto.Code.Clear();
        proto.Code.AddRange(result);
        return blocks.Count;
    }
}
