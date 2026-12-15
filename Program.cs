using System.Reflection;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;

namespace LuaObfuscationTech;

internal static class Program {
    private static int Main(string[] args) {
        try { return MainImpl(args); }
        catch(Exception ex) { Console.Error.WriteLine("LOT: " + ex.Message);return 1; }
    }
    private static int MainImpl(string[] argv) {
        var stopwatch=Stopwatch.StartNew();
        if(argv.Length==0 || argv.Contains("--help")||argv.Contains("-h")) {
            Console.WriteLine("Lua Obfuscation Tech " +
#if LOT_V48
                "V4.8 Beta\n" +
#elif LOT_V47
                "V4.7 Main\n" +
#elif LOT_V46
                "V4.6 Main\n" +
#elif LOT_V45
                "V4.5 Main\n" +
#elif LOT_V44
                "V4.4 Main\n" +
#else
                "V4.3 Main\n" +
#endif
                "  dotnet run --project src -- <input.lua> -o <output.lua> --preset <luau|fivem|lua51>\n"+
                "  --add-debug-lib: check for Luau debug.info at runtime (opt-in).\n"+
                "  --add-coroutine-lib: check for coroutine.wrap at runtime (opt-in).\n"+
                "  --mutations <off|light|normal|heavy> (default: normal).\n"+
                "  --cff <off|light|normal|heavy> (LOT v4.8; default normal).\n"+
                "  --if-bindings <off|local|const> (v4.7+ Luau Studio beta, default: off).\n"+
                "  Interactive v4.7+ Luau builds automatically upload protected output to Rubis and emit the ASCII logo loader.\n"+
                "  --no-rubis: save offline output; --rubis: force hosting when output is redirected.\n"+
                "  Macros: LOT_JIT, LOT_JITMAX, LOT_NO_VIRTUALIZE. See docs/macros.md.");
            return argv.Length==0 ? 1 : 0;
        }
        string? file=null,output=null;string preset="luau";string mutationMode="normal";string cffMode="normal";bool readable=false;bool addDebugLib=false;bool addCoroutineLib=false;bool noRubis=false;bool forceRubis=false;string ifBindingMode="off";
        for(int j=0;j<argv.Length;j++) {
            if(argv[j]=="-o" || argv[j]=="--out") {
                if(++j>=argv.Length)throw new Exception("Missing output filename");output=argv[j];
            } else if(argv[j]=="--readable-vm") { readable=true; } else if(argv[j]=="--no-rubis") { noRubis=true; } else if(argv[j]=="--rubis") { forceRubis=true; } else if(argv[j]=="--add-debug-lib") { addDebugLib=true; } else if(argv[j]=="--add-coroutine-lib") { addCoroutineLib=true; } else if(argv[j]=="--no-anti-tamper") { /* legacy compatibility: off */ } else if(argv[j]=="--anti-tamper") {
                if(++j>=argv.Length) throw new Exception("Missing anti-tamper value");
                if(argv[j]!="off") throw new Exception("Anti-tamper has been removed; omit --anti-tamper");
            } else if(argv[j]=="--if-bindings") {
                if(++j>=argv.Length)throw new Exception("Missing --if-bindings mode");
                ifBindingMode=argv[j].ToLowerInvariant();
                if(ifBindingMode is not ("off" or "local" or "const"))
                    throw new Exception("--if-bindings must be off, local or const");
            } else if(argv[j]=="--mutations") {
                if(++j>=argv.Length)throw new Exception("Missing mutation mode");
                mutationMode=argv[j].ToLowerInvariant();
                if(mutationMode is not ("off" or "light" or "normal" or "heavy"))
                    throw new Exception("--mutations must be off, light, normal or heavy");
            } else if(argv[j]=="--cff") {
                if(++j>=argv.Length)throw new Exception("Missing CFF mode");
                cffMode=argv[j].ToLowerInvariant();
                if(cffMode is not ("off" or "light" or "normal" or "heavy"))
                    throw new Exception("--cff must be off, light, normal or heavy");
            } else if(argv[j]=="--preset") {
                if(++j>=argv.Length)throw new Exception("Missing preset");preset=argv[j].ToLowerInvariant();
            } else if(argv[j].StartsWith('-'))throw new Exception("Unknown flag "+argv[j]);
            else if(file==null)file=argv[j];
            else throw new Exception("Unexpected argument "+argv[j]);
        }
        if(file==null || !File.Exists(file))throw new Exception("Input Lua source file not found");
        if(output==null)output=Path.ChangeExtension(file,".protected.lua");
        if(noRubis && forceRubis) throw new Exception("--rubis and --no-rubis cannot be combined");
        // The feature is still a Studio beta. Never silently emit it for
        // old Luau, Lua 5.1, FiveM, or an output that skips VM wrapping.
        if(ifBindingMode!="off" && (preset!="luau" || readable))
            throw new Exception("--if-bindings requires compact Roblox Luau output");
#if !LOT_V47
        if(ifBindingMode!="off")
            throw new Exception("--if-bindings is supported only by LOT v4.7+ Luau");
#endif
#if LOT_V47
        // Interactive local Luau builds default to an ASCII hosted-loader artifact.
        // Backend/bot invocations redirect stdout and additionally pass --no-rubis.
        bool useRubis=(forceRubis || (!noRubis && !Console.IsOutputRedirected)) && !noRubis && preset=="luau";
#else
        bool useRubis=false;
        if(forceRubis) throw new Exception("--rubis is supported only by v4.7+ Luau");
#endif
        if(forceRubis && preset!="luau")throw new Exception("Rubis loaders require Roblox Luau (game:HttpGet/loadstring)");
        if(useRubis && readable)throw new Exception("Cannot publicly host readable VM output; use --no-rubis");
        if(useRubis && Path.GetFullPath(file)==Path.GetFullPath(output))throw new Exception("Hosted loader output cannot overwrite input source");
        string protectedOutput=useRubis ? Path.GetFullPath(output)+".protected.luau" : output;
        var settings=preset switch {
            "luau" => LuaSyntaxOptions.All, // Loretta's broad syntax profile is needed for partial Luau constructs.
            "fivem" => LuaSyntaxOptions.FiveM,
            "lua51" => LuaSyntaxOptions.Lua51,
            _ => throw new Exception("Preset must be luau, fivem or lua51")
        };
        if((addDebugLib || addCoroutineLib) && preset!="luau")
            throw new Exception("The Debug and Coroutine library checks require Roblox Luau");
        Console.WriteLine("[LOT-PROGRESS] 8 Reading source");
        string source=File.ReadAllText(file,Encoding.UTF8);
        Console.WriteLine("[LOT-PROGRESS] 12 Preparing source");
        // Library checks belong to the VM loader, not the original script.
        // Disabled options are not tested and never modify user source.
        Console.WriteLine("[LOT-PROGRESS] 16 Parsing source syntax");
        var parsedSource=preset=="luau"?Compiler.NormalizeConstForValidation(source):source;
        var tree=LuaSyntaxTree.ParseText(parsedSource,new LuaParseOptions(settings),file);
        var diagnostics=tree.GetDiagnostics().Where(x=>x.Severity==DiagnosticSeverity.Error).ToArray();
        if(diagnostics.Length!=0) {
            foreach(var diagnostic in diagnostics.Take(20))Console.Error.WriteLine(diagnostic.ToString());
            throw new Exception($"Loretta rejected {diagnostics.Length} syntax error(s)");
        }
        // Loretta validates source and target syntax. V3's conservative lowering uses its own
        // small expression/statement parser; broader Loretta AST lowering is the next milestone.
        Console.WriteLine("[LOT-PROGRESS] 21 Source validated");
        Compiler compiler;
        Proto ir;
        Console.WriteLine("[LOT-PROGRESS] 30 Lowering to VM instructions");
        compiler=new Compiler(source,preset=="luau");
        ir=compiler.Compile();
        Console.WriteLine("[LOT-PROGRESS] 48 IR lowered");
        int rawInstructions=Count(ir);
        Console.WriteLine("[LOT-PROGRESS] 51 Optimizing instructions");
        BytecodeOptimizer.Optimize(ir);
        int optimizedInstructions=Count(ir);
        Console.WriteLine("[LOT-PROGRESS] 57 Applying mutations");
        BytecodeMutator.Mutate(ir,mutationMode);
#if LOT_V47
        int fused=FusionPass.Apply(ir);
        Console.WriteLine($"[LOT-PROGRESS] 61 Fused {fused} VM instruction pairs");
#endif
#if LOT_V48
        int branches=Vm48BranchPolymorph.Apply(ir,cffMode);
        int flattened=ControlFlowFlattener.Apply(ir,cffMode);
        Console.WriteLine($"[LOT-PROGRESS] 63 Control-flow mutations: {branches}; blocks: {flattened}");
#endif
        var ops=Enum.GetValues<Op>().ToArray();
        int[] shuffled=Enumerable.Range(1,ops.Length).ToArray();
        for(int idx=shuffled.Length-1;idx>0;idx--) {
            int other=RandomNumberGenerator.GetInt32(idx+1);
            (shuffled[idx],shuffled[other])=(shuffled[other],shuffled[idx]);
        }
        var map=ops.Select((x,index)=>(x,index)).ToDictionary(x=>x.x,x=>shuffled[x.index]);
        // Encode opcode ID with a per-build PC-dependent affine offset.
        int opSalt=RandomNumberGenerator.GetInt32(1,253),opStep=RandomNumberGenerator.GetInt32(1,253);
#if LOT_V48
        // The encoded VM derives its opcode salt from the decoded payload's
        // own 4-byte header. Changing those bytes changes instruction decode.
        int opSaltBase=opSalt;
#endif
        int[] fields={1,2,3};
        for(int idx=fields.Length-1;idx>0;idx--) {
            int other=RandomNumberGenerator.GetInt32(idx+1);
            (fields[idx],fields[other])=(fields[other],fields[idx]);
        }
        const string magicChars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        string magic=new string(Enumerable.Range(0,4)
            .Select(_=>magicChars[RandomNumberGenerator.GetInt32(magicChars.Length)]).ToArray());
#if LOT_V48
        opSalt=(opSaltBase+magic.Sum(ch=>(int)ch))%253;
#endif
        // Per-build codec parameters alter both the transport and lazy constant decoder.
        // This is layout diversification, NOT secure secret-key encryption.
        uint codecMul=(uint)(RandomNumberGenerator.GetInt32(16385,1048576)|1);
        uint codecAdd=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        Console.WriteLine("[LOT-PROGRESS] 66 VM encoded");
        var raw=Packing.Pack(ir,map,opSalt,opStep,fields,magic,codecMul,codecAdd,
#if LOT_V44
            isolatedCodec:true
#else
            isolatedCodec:false
#endif
            );
#if LOT_V47
        raw=Vm47ContainerV2.Repack(raw,codecMul,codecAdd,(uint)opSalt,(uint)opStep,fields);
        #if LOT_V48
        Console.WriteLine("[LOT-PROGRESS] 66 VM48-R6 storage families + indexed slots + branch mutation + execution integrity ready");
#else
        Console.WriteLine("[LOT-PROGRESS] 66 VM47V2-R5.6 trap const alpha-renamed affine container ready");
#endif
#endif
        uint seed=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        #if LOT_V44
        // An independent build-specific transform precedes the VM's legacy stream mask.
        // This changes the transport format; the client still holds the recovery parameters.
        uint betaSeed=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        uint betaMul=(uint)(RandomNumberGenerator.GetInt32(16385,1048576)|1);
        uint betaAdd=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        var transformed=new byte[raw.Length];
        uint betaState=betaSeed;
        for(int i=0;i<raw.Length;i++) {
            betaState=unchecked(betaState*betaMul+betaAdd);
            transformed[i]=unchecked((byte)(raw[i]+((betaState>>16)&255)+(i%251)));
        }
#if LOT_V45
        uint v45Seed=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        uint v45Mul=(uint)(RandomNumberGenerator.GetInt32(257,1048576)|1);
        uint v45Add=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        var v45Bytes=new byte[transformed.Length];
        uint v45State=v45Seed;
        for(int i=0;i<transformed.Length;i++) {
            v45State=unchecked(v45State*v45Mul+v45Add);
            v45Bytes[i]=unchecked((byte)(transformed[i]+((v45State>>24)&255)+(i%239)));
        }
#if LOT_V46
        uint v46Seed=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        uint v46Mul=(uint)(RandomNumberGenerator.GetInt32(257,1048576)|1);
        uint v46Add=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        var v46Bytes=new byte[v45Bytes.Length];
        uint v46State=v46Seed;
        for(int i=0;i<v45Bytes.Length;i++) {
            v46State=unchecked(v46State*v46Mul+v46Add);
            v46Bytes[i]=unchecked((byte)(v45Bytes[i]+((v46State>>16)&255)+(i%223)));
        }
        var cipher=Packing.Mask(v46Bytes,seed,codecMul,codecAdd);
#else
        var cipher=Packing.Mask(v45Bytes,seed,codecMul,codecAdd);
#endif
#else
        var cipher=Packing.Mask(transformed,seed,codecMul,codecAdd);
#endif
#else
        var cipher=Packing.Mask(raw,seed,codecMul,codecAdd);
#endif
        // A second reversible transport layer permutes masked VM bytes.
        // Unlike the virtual instruction format, this by itself is NOT security.
        int byteCount=cipher.Length;
        int weaveStep=1, weaveShift=0;
        if(byteCount>1) {
            weaveStep=RandomNumberGenerator.GetInt32(1,byteCount);
            while(Gcd(weaveStep,byteCount)!=1)
                weaveStep=RandomNumberGenerator.GetInt32(1,byteCount);
            weaveShift=RandomNumberGenerator.GetInt32(byteCount);
        }
        if(byteCount>16777216)
            throw new Exception("VM payload exceeds 16 MiB transport limit");
        var rewoven=new byte[byteCount];
        for(int idx=0;idx<byteCount;idx++)
            rewoven[(int)(((long)idx*weaveStep+weaveShift)%byteCount)]=cipher[idx];

        // Roblox's EncodingService has native Zstd support. Other targets stay
        // portable: Luau uses Base85(Zstd(permuted+masked bytes)); Lua51/FiveM
        // uses Base85(permuted+masked bytes).
        bool useZstd=preset=="luau";
#if LOT_V48
        // Post-Zstd decode recovers two more build-specific affine layers
        // before the existing permutation and VM instruction stream.
        var postCodec=Vm48PostCodec.Encode(rewoven);
        byte[] wire=postCodec.Data;
        string postDecoder=postCodec.Decoder;
#else
        byte[] wire=rewoven;
        string postDecoder="";
#endif
        if(useZstd) {
            using var compressor=new ZstdSharp.Compressor(3);
            wire=compressor.Wrap(wire).ToArray();
        }
        Console.WriteLine("[LOT-PROGRESS] 78 Transport built");
        var (data, customAlphabet) = Base85.Encode(wire);
        using Stream? res=Assembly.GetExecutingAssembly().GetManifestResourceStream(
#if LOT_V47
            "LuaObfuscationTech.Vm47.lua"
#else
            "LuaObfuscationTech.Vm.lua"
#endif
        );
        if(res==null)throw new Exception("Embedded Vm.lua resource missing");
        using var rd=new StreamReader(res);
        string vm=Base85.InstallDecoder(rd.ReadToEnd());
#if LOT_V44
        // Separate Beta transport decoder and checksum keyed by build-specific constants.
        string restore=$$"""
    local recovered={}
    local betaState={{betaSeed}}
    for i=1,#bytes do
        betaState=(betaState*{{betaMul}}+{{betaAdd}})%4294967296
        recovered[i]=string.char((bytes[i]:byte(1)-math.floor(betaState/65536)%256-((i-1)%251))%256)
    end
    local raw=table.concat(recovered)
    local betaDigest={{betaSeed}}%4294967296
    for i=1,#raw do betaDigest=(betaDigest*65599+raw:byte(i)+(i-1)%251)%4294967296 end
    local betaValid=betaDigest=={{V44Digest(raw,betaSeed)}}
""";
#if LOT_V45
        string restore45=$$"""
    local decoded45={}
    local state45={{v45Seed}}
    for i=1,#bytes do
        state45=(state45*{{v45Mul}}+{{v45Add}})%4294967296
        decoded45[i]=string.char((bytes[i]:byte(1)-math.floor(state45/16777216)%256-((i-1)%239))%256)
    end
    bytes=decoded45
""";
        restore=restore45+restore;
#if LOT_V46
        string restore46=$$"""
    local decoded46={}
    local state46={{v46Seed}}
    for i=1,#bytes do
        state46=(state46*{{v46Mul}}+{{v46Add}})%4294967296
        decoded46[i]=string.char((bytes[i]:byte(1)-math.floor(state46/65536)%256-((i-1)%223))%256)
    end
    bytes=decoded46
""";
        restore=restore46+restore;
#endif
#endif
        vm=vm.Replace("local raw=table.concat(bytes)",restore,StringComparison.Ordinal);
        vm=vm.Replace("local intact=((b*65536+a)==@CHECKSUM@)","local intact=betaValid and ((b*65536+a)==@CHECKSUM@)",StringComparison.Ordinal);
        vm=vm.Replace("local pos=(intact and validHeader) and 5 or (#raw+1)",
            "if not intact or not validHeader then local broken={} for i=1,#raw do broken[i]=string.char((raw:byte(i)+i+seed)%256) end raw=table.concat(broken) return {n=0} end local pos=5",
            StringComparison.Ordinal);
        // The outer Adler is computed over transformed bytes; the inner digest is
        // computed after recovery. Invalid source fails closed without a LOT banner.
#endif
        // The template starts with reference codec numbers so legacy fixtures keep
        // working; production output receives independently sampled parameters.
        vm=vm.Replace("1664525",codecMul.ToString(System.Globalization.CultureInfo.InvariantCulture),StringComparison.Ordinal)
             .Replace("1013904223",codecAdd.ToString(System.Globalization.CultureInfo.InvariantCulture),StringComparison.Ordinal);
        vm=vm.Replace("-- @UNPACK_LAYERS@", BuildUnpackLayers(useZstd,weaveStep,weaveShift,byteCount,postDecoder));
#if LOT_V47
        vm=Vm47ContainerV2.InstallParser(vm);
        vm=Vm47ContainerV2.InstallDirectFetch(vm);
        vm=LotRuntimeGuard.Install(vm,addDebugLib,addCoroutineLib);
#if LOT_V48
        // Legacy runtime anti-tamper/integrity enforcement removed.
        // Keep storage and lexical runtime behavior; only optional library gates remain.
        vm=Vm48StorageFamilies.Install(vm);
        vm=Vm48LexicalDepth.Install(vm);
#endif
#endif
        // Independent randomized method names and indirect handler indices.
        // Method calls, rather than one readable if/elseif opcode chain, execute instructions.
        int handlerShift=RandomNumberGenerator.GetInt32(1,508);
        int fetchState=RandomNumberGenerator.GetInt32(0x1000,0x7000);
        int execState=RandomNumberGenerator.GetInt32(0xA000,0xF000);
        int stateBoundary=RandomNumberGenerator.GetInt32(0x8000,0x9000);
        string entryMethod=MethodName();
        string nextMethod=MethodName();
        string invokeMethod=MethodName();
        while(nextMethod==invokeMethod || nextMethod==entryMethod || invokeMethod==entryMethod) {
            nextMethod=MethodName();invokeMethod=MethodName();
        }
        #if LOT_V47
        vm=vm.Replace("-- @V47_OP_ROLL_READ@",
             "t.opRoll=u();if t.opRoll<=0 or t.opRoll>=253 then pos=pos+raw:byte(#raw+1) end",StringComparison.Ordinal)
             .Replace("-t.opBias@V47_OP_ROLL_OFFSET@", "-t.opBias-((offset%11)*(offset%11)+t.opRoll)",StringComparison.Ordinal)
             .Replace("-p.opBias@V47_OP_ROLL_OFFSET@", "-p.opBias-((offset%11)*(offset%11)+p.opRoll)",StringComparison.Ordinal);
#endif
        vm=VmEmitter.ShuffleHandlerRegistrations(vm);
#if LOT_V48
        vm=VmEmitter.RandomizeHandlerShapes(vm);
#endif
        foreach(var kv in map)vm=vm.Replace("@"+kv.Key+"@",kv.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        vm=vm.Replace("@ALPHABET@",customAlphabet)
             .Replace("@PAYLOAD@",data)
             .Replace("@SEED@",seed.ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@CHECKSUM@",Packing.Adler(
#if LOT_V46
                 v46Bytes
#elif LOT_V45
                 v45Bytes
#elif LOT_V44
                 transformed
#else
                 raw
#endif
                 ).ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@OP_SALT@",
#if LOT_V48
                 $"(({opSaltBase}+raw:byte(1)+raw:byte(2)+raw:byte(3)+raw:byte(4))%253)"
#else
                 opSalt.ToString(System.Globalization.CultureInfo.InvariantCulture)
#endif
                 )
             .Replace("@OP_STEP@",opStep.ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@OP_FIELD@",fields[0].ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@ARG_FIELD@",fields[1].ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@NEXT_FIELD@",fields[2].ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@PRESET@",preset)
             .Replace("@MAGIC@",magic)
             .Replace("@HANDLER_SHIFT@",handlerShift.ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@HANDLER_MOD@","509")
             .Replace("@FETCH_STATE@",fetchState.ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@EXEC_STATE@",execState.ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@STATE_BOUNDARY@",stateBoundary.ToString(System.Globalization.CultureInfo.InvariantCulture))
             .Replace("@NEXT_METHOD@",nextMethod)
             .Replace("@INVOKE_METHOD@",invokeMethod);
#if LOT_V48
        vm=Vm48RuntimeDiagnostics.Install(vm);
#endif
        if(vm.Contains("@HANDLER_") || vm.Contains("@NEXT_METHOD@") || vm.Contains("@INVOKE_METHOD@") || vm.Contains("@FETCH_STATE@") || vm.Contains("@EXEC_STATE@") || vm.Contains("@STATE_BOUNDARY@"))
            throw new InvalidOperationException("Unresolved VM code generation marker");
        if(!readable) {
            vm=VmEmitter.RandomizeRuntimeFields(vm);
            vm=VmEmitter.MinifyAndRename(vm);
#if LOT_V47
            if(preset=="luau")
                vm=VmEmitter.PromoteImmutableLocalsToConst(vm);
            vm=Renamer.Rename(vm);
#endif
#if LOT_V47
            if(vm.Contains("endfunction",StringComparison.Ordinal) ||
               vm.Contains("thenfunction",StringComparison.Ordinal) ||
               vm.Contains("dofunction",StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "VM token separator failure detected after minification");
#endif
#if LOT_V47
            if(vm.Contains("0xa53c71e7",StringComparison.OrdinalIgnoreCase) ||
               vm.Contains("2772201959",StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "VM47V2 stale numeric discriminator detected");
#endif
            #if LOT_V44
#if LOT_V47
            #if LOT_V48
            vm=WrapWithWatermark(vm,"Protected by LOT v4.8 | https://discord.gg/K4zYKzj5PN",ifBindingMode);
#else
            vm=WrapWithWatermark(vm,"Protected by LOT v4.7 | https://discord.gg/K4zYKzj5PN",ifBindingMode);
#endif
            if(vm.StartsWith("return "+"select(2",StringComparison.Ordinal) ||
               !vm.StartsWith("-- This file has been protected using LOT " +
#if LOT_V48
                "4.8",
#else
                "4.7",
#endif
                StringComparison.Ordinal))
                throw new InvalidOperationException("LOT generated wrapper regression detected");
#elif LOT_V46
            vm=WrapWithWatermark(vm,"Protected by LOT v4.6 | https://discord.gg/K4zYKzj5PN");
#elif LOT_V45
            vm=WrapWithWatermark(vm,"Protected by LOT v4.5 | https://discord.gg/K4zYKzj5PN");
#else
            vm=WrapWithWatermark(vm,"Protected by LOT v4.4 | https://discord.gg/K4zYKzj5PN");
#endif
#else
            vm=WrapWithWatermark(vm,"Protected by LOT v4.3 | https://discord.gg/K4zYKzj5PN");
#endif
        }
        // The shipped loader has no generic named failure routine or fixed diagnostics.
        // A target-specific encoder may not accidentally reintroduce one.
        if(vm.Contains("trip()",StringComparison.Ordinal) ||
           vm.Contains("error(nil,0)",StringComparison.Ordinal) ||
           vm.Contains("encoded program integrity failure",StringComparison.Ordinal))
            throw new InvalidOperationException("Generated loader contains a legacy diagnostic stub");
        // Inject plain native function bodies after generic VM token renaming.
        // This deliberately leaves NO_VIRTUALIZE function source visible.
        string nativeLiteral="{"+string.Join(",",compiler.NativeFunctions)+"}";
        vm=vm.Replace("__LOT_NATIVE_LITERAL__",nativeLiteral,StringComparison.Ordinal);
        Console.WriteLine("[LOT-PROGRESS] 91 Emitting output");
        File.WriteAllText(protectedOutput,vm,new UTF8Encoding(false));
        Console.WriteLine($"[LOT] preset={preset}, debug_lib={addDebugLib}, coroutine_lib={addCoroutineLib}, mutations={mutationMode}, instructions={rawInstructions}->{optimizedInstructions}->{Count(ir)}, payload={raw.Length} bytes, wire={wire.Length} bytes, zstd={useZstd}, elapsed={stopwatch.ElapsedMilliseconds}MS");
        if(useRubis) {
            Console.WriteLine("[LOT-PROGRESS] 94 Uploading obfuscated payload to Rubis");
            // Fail closed: never substitute the original Lua source on upload errors.
            RubisCli.Publish(protectedOutput,output,
#if LOT_V48
                "4.8"
#else
                "4.7"
#endif
                );
            Console.WriteLine("[LOT-PROGRESS] 100 Hosted ASCII loader ready");
            Console.WriteLine($"[LOT] protected intermediate: {protectedOutput}");
        }
        Console.WriteLine($"[LOT] created {Path.GetFullPath(output)}");
        return 0;
    }
#if LOT_V44
    private static uint V44Digest(byte[] data,uint seed) {
        uint hash=seed;
        for(int i=0;i<data.Length;i++) hash=unchecked(hash*65599u+data[i]+(uint)(i%251));
        return hash;
    }
#endif
    // Local wrapper so Program.cs also compiles against older VmEmitter.cs builds.
    private static string WrapWithWatermark(string compactVm, string marker, string ifBindingMode="off") {
        string version = marker.Contains("v4.8",StringComparison.Ordinal) ? "4.8" :
                         marker.Contains("v4.7",StringComparison.Ordinal) ? "4.7" :
                         marker.Contains("v4.6",StringComparison.Ordinal) ? "4.6" :
                         marker.Contains("v4.5",StringComparison.Ordinal) ? "4.5" :
                         marker.Contains("v4.4",StringComparison.Ordinal) ? "4.4" : "4.3";
        return VmEmitter.WrapAsTable(compactVm,version,luau:version is "4.7" or "4.8",ifBindingMode:ifBindingMode);
    }


    private static int Gcd(int a,int b) {
        while(b!=0) { int r=a%b; a=b; b=r; }
        return a;
    }

    private static string BuildUnpackLayers(bool useZstd,int step,int shift,int length,string postDecoder) {
        string unpack=useZstd ? """
    local codec=game:GetService("EncodingService")
    local frame=buffer.fromstring(cipher)
    local expected=codec:GetDecompressedBufferSize(frame,Enum.CompressionAlgorithm.Zstd)
    if not expected or expected>16777216 then cipher=cipher..string.char(cipher:byte(#cipher+1)) end
    cipher=buffer.tostring(codec:DecompressBuffer(frame,Enum.CompressionAlgorithm.Zstd))
""" : "";
        unpack+=postDecoder;
        // Lua arithmetic uses doubles on Lua 5.1; the long products in the
        // permutation are bounded by the 16MiB maximum VM transport size.
        unpack+=$$"""
    if #cipher~={{length}} then cipher=cipher..string.char(cipher:byte(#cipher+1)) end
    local rewoven={}
    for i=0,#cipher-1 do
        local offset=(i*{{step}}+{{shift}})%#cipher
        rewoven[i+1]=cipher:sub(offset+1,offset+1)
    end
    cipher=table.concat(rewoven)
""";
        return unpack;
    }

    private static string MethodName() {
        const string chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        var random=RandomNumberGenerator.GetBytes(7);
        var name=new char[7];
        for(int i=0;i<name.Length;i++) name[i]=chars[random[i]%chars.Length];
        return new string(name);
    }
    private static int Count(Proto p) => p.Code.Count+p.Children.Sum(Count);
}
