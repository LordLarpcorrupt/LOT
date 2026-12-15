#if LOT_V47
using System.Security.Cryptography;
namespace LuaObfuscationTech;
internal static class FusionPass {
  private static readonly Dictionary<Op,Op> Fused=new() {
    [Op.Add]=Op.KAdd,
    [Op.Sub]=Op.KSub,
    [Op.Mul]=Op.KMul,
    [Op.Div]=Op.KDiv,
    [Op.Mod]=Op.KMod,
    [Op.Pow]=Op.KPow,
    [Op.IDiv]=Op.KIDiv,
    [Op.Cat]=Op.KCat,
    [Op.Eq]=Op.KEq,
    [Op.Ne]=Op.KNe,
    [Op.Lt]=Op.KLt,
    [Op.Le]=Op.KLe,
    [Op.Gt]=Op.KGt,
    [Op.Ge]=Op.KGe,
  };
  internal static int Apply(Proto root) {
    int count=ApplyOne(root);
    foreach(var child in root.Children)count+=Apply(child);
    return count;
  }
  private static int ApplyOne(Proto p) {
    var old=p.Code.ToArray();int n=old.Length;
    if(n<2)return 0;
    var targets=new HashSet<int>{0};
    for(int i=0;i<n;i++)if(IsBranch(old[i].Op)) {
      if(old[i].A<0 || old[i].A>=n)throw new InvalidOperationException("Invalid fusion jump target");
      targets.Add(old[i].A);
    }
    var remap=new int[n];var result=new List<Ins>(n);int count=0;
    for(int i=0;i<n;i++) {
      remap[i]=result.Count;
      if(i+1<n && old[i].Op==Op.K && !targets.Contains(i+1)
         && Fused.TryGetValue(old[i+1].Op,out var newOp)
         && RandomNumberGenerator.GetInt32(100)<85) {
        result.Add(new Ins(newOp,old[i].A));
        remap[i+1]=result.Count-1;i++;count++;
      } else result.Add(old[i]);
    }
    if(count==0)return 0;
    for(int i=0;i<n;i++)if(IsBranch(old[i].Op)) {
      int at=remap[i];result[at]=result[at] with {A=remap[old[i].A]};
    }
    p.Code.Clear();p.Code.AddRange(result);
    return count;
  }
  private static bool IsBranch(Op op)=>op is Op.Jump or Op.JFalse or Op.JTrue or Op.IterNext;
}
#endif
