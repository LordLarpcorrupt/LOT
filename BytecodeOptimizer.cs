namespace LuaObfuscationTech;

/// <summary>
/// Remove unreachable IR instructions without changing live stack effects.
/// Executed before optional randomized instruction mutations.
/// </summary>
internal static class BytecodeOptimizer {
    internal static void Optimize(Proto root) {
        foreach(var child in root.Children) Optimize(child);
        var code=root.Code;
        if(code.Count==0)return;
        int n=code.Count;
        var reachable=new bool[n];
        var todo=new Stack<int>();
        todo.Push(0);
        while(todo.Count>0) {
            int pc=todo.Pop();
            if(pc==n)continue;
            if(pc<0 || pc>n)throw new InvalidOperationException("Invalid control-flow edge in IR");
            if(reachable[pc])continue;
            reachable[pc]=true;
            var op=code[pc];
            if(op.Op is Op.Jump or Op.JFalse or Op.JTrue or Op.IterNext) {
                if(op.A<0 || op.A>=n)throw new InvalidOperationException("Invalid branch target in IR");
                todo.Push(op.A);
            }
            if(op.Op is not (Op.Jump or Op.Ret) && pc+1<n)
                todo.Push(pc+1);
        }
        if(reachable.All(x=>x))return;
        var location=new int[n];
        var rewritten=new List<Ins>(n);
        for(int i=0;i<n;i++) {
            if(!reachable[i]) {location[i]=-1;continue;}
            location[i]=rewritten.Count;
            rewritten.Add(code[i]);
        }
        for(int i=0;i<rewritten.Count;i++) {
            var ins=rewritten[i];
            if(ins.Op is Op.Jump or Op.JFalse or Op.JTrue or Op.IterNext) {
                if(location[ins.A]<0)throw new InvalidOperationException("Branch to unreachable instruction");
                rewritten[i]=ins with {A=location[ins.A]};
            }
        }
        code.Clear();
        code.AddRange(rewritten);
    }
}
