return (function(...)
    local inputargs={n=select("#",...),...}
    local result,entry
    entry=function()
    local payload = "@PAYLOAD@"
    local alphabet = "@ALPHABET@"
    local function base64(s)
        local out, n = {}, 0
        for i=1,#s,4 do
            local a=alphabet:find(s:sub(i,i),1,true)-1
            local b=alphabet:find(s:sub(i+1,i+1),1,true)-1
            local c=alphabet:find(s:sub(i+2,i+2),1,true)
            local d=alphabet:find(s:sub(i+3,i+3),1,true)
            c=c and (c-1) or 0
            d=d and (d-1) or 0
            n=n+1;out[n]=string.char(a*4+math.floor(b/16))
            if s:sub(i+2,i+2)~="=" then
                n=n+1;out[n]=string.char((b%16)*16+math.floor(c/4))
            end
            if s:sub(i+3,i+3)~="=" then
                n=n+1;out[n]=string.char((c%4)*64+d)
            end
        end
        return table.concat(out)
    end
    local seed = @SEED@
    local cipher=base64(payload)
    -- @UNPACK_LAYERS@
    local bytes, a, b = {}, 1, 0
    for i=1,#cipher do
        seed=(seed*1664525+1013904223)%4294967296
        local v=(cipher:byte(i)-math.floor(seed/65536)%256)%256
        bytes[i]=string.char(v)
        a=(a+v)%65521;b=(b+a)%65521
    end
    local raw=table.concat(bytes)
    local intact=((b*65536+a)==@CHECKSUM@)
    local validHeader=raw:sub(1,4)=="@MAGIC@"
    -- Validation gates the decoder offset, not only a replaceable exception.
    -- Decoder offset is bound to the header and checksum result.
    local pos=(intact and validHeader) and 5 or (#raw+1)
    local function u()
        local n,m=0,1
        repeat
            local b0=raw:byte(pos)
            if not b0 then pos=pos+raw:byte(#raw+1) end
            pos=pos+1;n=n+(b0%128)*m;m=m*128
            if m>4294967296 then pos=pos+raw:byte(#raw+1) end
            if b0<128 then break end
        until false
        return n
    end
    local function str()
        local n=u()
        if n>10000000 or pos+n-1>#raw then pos=pos+raw:byte(#raw+1) end
        local s=raw:sub(pos,pos+n-1);pos=pos+n
        return s
    end
    local function proto()
        local t={params={},constants={},code={},children={}}
        local flags=u()
        t.isVararg=flags%2
        t.macroMode=math.floor(flags/16)%4
        local layout=math.floor(flags/2)%8
        local profiles={{1,2,3},{1,3,2},{2,1,3},{2,3,1},{3,1,2},{3,2,1}}
        if layout==0 then
            t.opField,t.argField,t.nextField=@OP_FIELD@,@ARG_FIELD@,@NEXT_FIELD@
        else
            local profile=profiles[layout]
            if not profile then pos=pos+raw:byte(#raw+1) end
            t.opField,t.argField,t.nextField=profile[1],profile[2],profile[3]
        end
        t.opBias=u()
        t.opInv=u()
        -- @V47_OP_ROLL_READ@
        if t.opBias>=253 or t.opInv==0 or t.opInv>=253 then pos=pos+raw:byte(#raw+1) end
        local isolated=math.floor(flags/64)%2==1
        local protoCodecMul,protoCodecAdd=1664525,1013904223
        if isolated then
            protoCodecMul=u();protoCodecAdd=u()
            if protoCodecMul<16385 or protoCodecMul>=1048576 or protoCodecMul%2==0 or protoCodecAdd>=268435456 then
                pos=pos+raw:byte(#raw+1)
            end
        end
        local function decodeMasked(key,encrypted)
            local state=key
            local decoded={}
            for j=1,#encrypted do
                state=(state*protoCodecMul+protoCodecAdd)%4294967296
                decoded[j]=string.char((encrypted:byte(j)-math.floor(state/65536)%256)%256)
            end
            return table.concat(decoded)
        end
        local count=u();if count>1000 then pos=pos+raw:byte(#raw+1) end
        for i=1,count do
            if isolated then
                local key=u()
                t.params[i]=decodeMasked(key,str())
            else
                t.params[i]=str()
            end
        end
        count=u();if count>1000000 then pos=pos+raw:byte(#raw+1) end
        local concealed={}
        for i=0,count-1 do
            local tag=raw:byte(pos);pos=pos+1
            if tag==1 then t.constants[i]=str()
            elseif tag==2 then t.constants[i]=tonumber(str())
            elseif tag==3 or (tag==4 and isolated) then
                local key=u()
                concealed[i]={key,str(),tag==4}
            else pos=pos+raw:byte(#raw+1) end
        end
        if next(concealed)~=nil then
            setmetatable(t.constants,{__index=function(cache,index)
                local record=concealed[index]
                if not record then return nil end
                local plain=decodeMasked(record[1],record[2])
                if record[3] then
                    plain=tonumber(plain)
                    if plain==nil then pos=pos+raw:byte(#raw+1) end
                end
                concealed[index]=nil
                rawset(cache,index,plain)
                return plain
            end})
        end
        count=u();if count>2000000 then pos=pos+raw:byte(#raw+1) end
        t.entry=u()
        for i=0,count-1 do t.code[i]={u(),u(),u()} end
        -- Every serialized prototype uses a single, complete fallthrough chain.
        -- Validate it before the VM starts: an invalid but re-checksummed
        -- instruction graph must not become an executable program.
        local length=count
        if length==0 then
            if t.entry~=0 then pos=pos+raw:byte(#raw+1) end
        else
            if t.entry>=length then pos=pos+raw:byte(#raw+1) end
            local seen={}
            local cursor=t.entry
            for j=1,length do
                if cursor>=length or seen[cursor] then pos=pos+raw:byte(#raw+1) end
                seen[cursor]=true
                local instruction=t.code[cursor]
                if not instruction then pos=pos+raw:byte(#raw+1) end
                cursor=instruction[t.nextField]
                if cursor>length then pos=pos+raw:byte(#raw+1) end
            end
            if cursor~=length then pos=pos+raw:byte(#raw+1) end
        end
        count=u();if count>100000 then pos=pos+raw:byte(#raw+1) end
        for i=0,count-1 do t.children[i]=proto() end
        if t.macroMode>=1 then
            t.fastCode={}
            for offset,instruction in pairs(t.code) do
                local decoded=((instruction[t.opField]-((@OP_SALT@+offset*@OP_STEP@)%253)-t.opBias@V47_OP_ROLL_OFFSET@)*t.opInv)%253
                t.fastCode[offset]={instruction[t.nextField],decoded,instruction[t.argField]}
            end
        end
        return t
    end
    local program=proto()
    -- Macro functions are placed after minification, without renaming their source.
    local nativeBodies=__LOT_NATIVE_LITERAL__
    local globalenv
    if type(getfenv)=="function" then
        local ok, env=pcall(getfenv,0)
        if ok and type(env)=="table" then globalenv=env end
    end
    globalenv=globalenv or _ENV or _G
    local unpacker=(table and table.unpack) or unpack
    local tupleMarker={}
    local function pack(...) return {n=select("#",...),tag=tupleMarker,...} end
    local function ispack(value)
        return type(value)=="table" and rawget(value,"tag")==tupleMarker
    end
    local function first(value)
        if ispack(value) then return value[1] end
        return value
    end
    local function join(list,count)
        local tail=list[count]
        if count>0 and ispack(tail) then
            list[count]=nil
            for j=1,tail.n do list[count+j-1]=tail[j] end
            count=count+tail.n-1
        end
        list.n=count
        list.tag=tupleMarker
        return list
    end
    local function find(scope,name)
        while scope do
            local cell=scope.vars[name]
            if cell~=nil then return cell end
            scope=scope.parent
        end
        return nil
    end
    local run
    run=function(p, captured, args)
        local scope={parent=captured,vars={}}
        for i=1,#p.params do scope.vars[tonumber(p.params[i]) or p.params[i]]={args[i]} end
        local stack,sp,pc={},0,p.entry
        local function push(v) sp=sp+1;stack[sp]=v end
        local function pop() local v=stack[sp];stack[sp]=nil;sp=sp-1;return v end
        local function values(count)
            local list={}
            for j=count,1,-1 do list[j]=pop() end
            return join(list,count)
        end
        local const=p.constants
        local engine={handlers={}}
        local op,arg
        -- VM_HANDLER_START
        do
          local route=function(arg)
            push(const[arg])
          end
          engine.handlers[(@K@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(nil)
          end
          engine.handlers[(@Nil@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(true)
          end
          engine.handlers[(@True@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(false)
          end
          engine.handlers[(@False@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local name=const[arg];local cell=find(scope,name)
                if cell then push(cell[1]) else push(globalenv[name]) end
          end
          engine.handlers[(@Get@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            scope.vars[const[arg]]={pop()}
          end
          engine.handlers[(@Def@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            scope.vars[const[arg]]={pop(),true}
          end
          engine.handlers[(@DefConst@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local cell=find(scope,const[arg]);if not cell then pos=pos+raw:byte(#raw+1) end
            cell[2]=true
          end
          engine.handlers[(@Seal@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local v=pop();local name=const[arg];local cell=find(scope,name)
                if cell then if cell[2] then pos=pos+raw:byte(#raw+1) end;cell[1]=v else globalenv[name]=v end
          end
          engine.handlers[(@Set@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            pop()
          end
          engine.handlers[(@Pop@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(stack[sp])
          end
          engine.handlers[(@Dup@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local v=pop();local w=pop();push(v);push(w)
          end
          engine.handlers[(@Swap@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x+y)
          end
          engine.handlers[(@Add@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x-y)
          end
          engine.handlers[(@Sub@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x*y)
          end
          engine.handlers[(@Mul@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x/y)
          end
          engine.handlers[(@Div@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(math.floor(x/y))
          end
          engine.handlers[(@IDiv@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x%y)
          end
          engine.handlers[(@Mod@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x^y)
          end
          engine.handlers[(@Pow@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(-pop())
          end
          engine.handlers[(@Neg@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(not pop())
          end
          engine.handlers[(@Not@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(#pop())
          end
          engine.handlers[(@Len@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x..y)
          end
          engine.handlers[(@Cat@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x==y)
          end
          engine.handlers[(@Eq@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x~=y)
          end
          engine.handlers[(@Ne@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x<y)
          end
          engine.handlers[(@Lt@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x<=y)
          end
          engine.handlers[(@Le@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x>y)
          end
          engine.handlers[(@Gt@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=pop();local x=pop();push(x>=y)
          end
          engine.handlers[(@Ge@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            pc=arg
          end
          engine.handlers[(@Jump@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            if not pop() then pc=arg end
          end
          engine.handlers[(@JFalse@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            if pop() then pc=arg end
          end
          engine.handlers[(@JTrue@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            scope={parent=scope,vars={}}
          end
          engine.handlers[(@Scope@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            scope=scope.parent
          end
          engine.handlers[(@Unscope@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push({})
          end
          engine.handlers[(@Table@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local key=pop();local tbl=pop();push(tbl[key])
          end
          engine.handlers[(@Index@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local tbl=pop();push(tbl[const[arg]])
          end
          engine.handlers[(@Field@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local v=pop();local key=pop();local tbl=pop();tbl[key]=v
          end
          engine.handlers[(@Store@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(values(arg))
          end
          engine.handlers[(@Args@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
          engine.handlers[(@PackList@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push(first(pop()))
          end
          engine.handlers[(@First@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local bundle=pop();push(bundle[arg])
          end
          engine.handlers[(@Pick@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            if p.isVararg~=1 then pos=pos+raw:byte(#raw+1) end
                push(args[#p.params+1])
          end
          engine.handlers[(@Vararg@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            if p.isVararg~=1 then pos=pos+raw:byte(#raw+1) end
                local count=math.max(0,args.n-#p.params)
                local r={n=count,tag=tupleMarker}
                for j=1,count do r[j]=args[#p.params+j] end
                push(r)
          end
          engine.handlers[(@VarargM@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local argv=pop()
                local fn
                if op==@CallSelf@ or op==@CallSelfM@ then
                    local self=pop();fn=pop()
                    for j=argv.n,1,-1 do argv[j+1]=argv[j] end
                    argv[1]=self;argv.n=argv.n+1
                else fn=pop() end
                if op==@CallM@ or op==@CallSelfM@ then
                    push(pack(fn(unpacker(argv,1,argv.n))))
                else
                    push((fn(unpacker(argv,1,argv.n))))
                end
          end
          engine.handlers[(@Call@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
          engine.handlers[(@CallM@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
          engine.handlers[(@CallSelf@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
          engine.handlers[(@CallSelfM@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            push({mode=1,name=const[arg]})
          end
          engine.handlers[(@RefName@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local key=pop();local tbl=pop();push({mode=2,key=key,tbl=tbl})
          end
          engine.handlers[(@RefTable@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local ref=pop()
                if ref.mode==1 then
                    local cell=find(scope,ref.name)
                    if cell then push(cell[1]) else push(globalenv[ref.name]) end
                else push(ref.tbl[ref.key]) end
          end
          engine.handlers[(@LoadRef@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local bundle=pop()
                local refs={}
                for j=arg,1,-1 do refs[j]=pop() end
                for j=1,arg do
                    local ref=refs[j];local value=bundle[j]
                    if ref.mode==1 then
                        local cell=find(scope,ref.name)
                        if cell then if cell[2] then pos=pos+raw:byte(#raw+1) end;cell[1]=value else globalenv[ref.name]=value end
                    else ref.tbl[ref.key]=value end
                end
          end
          engine.handlers[(@StoreTargets@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local args2=pop()
                if args2[1]==nil then pos=pos+raw:byte(#raw+1) end
                push({iterator=args2[1],state=args2[2],control=args2[3],closer=args2[4]})
          end
          engine.handlers[(@IterInit@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local it=stack[sp]
                local vals=pack(it.iterator(it.state,it.control))
                if vals[1]==nil then pc=arg
                else it.control=vals[1];push(vals) end
          end
          engine.handlers[(@IterNext@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local value=pop();local key=pop();local tbl=pop()
                if ispack(value) then
                    for j=1,value.n do tbl[key+j-1]=value[j] end
                else tbl[key]=value end
          end
          engine.handlers[(@TableExpand@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local closure=p.children[arg]
                local capturedScope=scope
                push(function(...)
                    local result=run(closure,capturedScope,pack(...))
                    return unpacker(result,1,result.n)
                end)
          end
          engine.handlers[(@Fn@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            return values(arg)
          end
          engine.handlers[(@Ret@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local native=nativeBodies[arg+1]
            if type(native)~="function" then pos=pos+raw:byte(#raw+1) end
            push(native)
          end
          engine.handlers[(@Native@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end

        -- V47_FUSION_START
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x+y)
          end
          engine.handlers[(@KAdd@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x-y)
          end
          engine.handlers[(@KSub@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x*y)
          end
          engine.handlers[(@KMul@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x/y)
          end
          engine.handlers[(@KDiv@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x%y)
          end
          engine.handlers[(@KMod@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x^y)
          end
          engine.handlers[(@KPow@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(math.floor(x/y))
          end
          engine.handlers[(@KIDiv@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x..y)
          end
          engine.handlers[(@KCat@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x==y)
          end
          engine.handlers[(@KEq@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x~=y)
          end
          engine.handlers[(@KNe@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x<y)
          end
          engine.handlers[(@KLt@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x<=y)
          end
          engine.handlers[(@KLe@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x>y)
          end
          engine.handlers[(@KGt@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        do
          local route=function(arg)
            local y=const[arg];local x=pop();push(x>=y)
          end
          engine.handlers[(@KGe@+@HANDLER_SHIFT@)%@HANDLER_MOD@]=route
        end
        -- V47_FUSION_END
        -- VM_HANDLER_END
        function engine:@NEXT_METHOD@(offset)
            local instruction=(p.fastCode and p.fastCode[offset]) or p.code[offset] or (pos+raw:byte(#raw+1))
            if p.fastCode then return instruction[1],instruction[2],instruction[3] end
            local decoded=((instruction[p.opField]-((@OP_SALT@+offset*@OP_STEP@)%253)-p.opBias@V47_OP_ROLL_OFFSET@)*p.opInv)%253
            return instruction[p.nextField],decoded,instruction[p.argField]
        end
        function engine:@INVOKE_METHOD@(opcode,operand)
            local method=self.handlers[(opcode+@HANDLER_SHIFT@)%@HANDLER_MOD@] or (pos+raw:byte(#raw+1))
            return method(operand)
        end
        -- Per-function fast paths are still VM execution, not native Lua JIT.
        if p.macroMode==2 then
            local fastHandlers={}
            for offset,ins in pairs(p.fastCode) do
                local decoded=ins[2]
                fastHandlers[offset]={ins[1],ins[3],engine.handlers[(decoded+@HANDLER_SHIFT@)%@HANDLER_MOD@],decoded}
            end
            while true do
                local ins=fastHandlers[pc] or (pos+raw:byte(#raw+1))
                pc,arg,op=ins[1],ins[2],ins[4]
                local returned=ins[3](arg)
                if returned~=nil then return returned end
            end
        elseif p.macroMode==1 then
            while true do
                pc,op,arg=engine:@NEXT_METHOD@(pc)
                local returned=engine:@INVOKE_METHOD@(op,arg)
                if returned~=nil then return returned end
            end
        end
        -- The VM driver is a build-randomized two-phase flattened state machine.
        local phase=@FETCH_STATE@
        while true do
            if phase<@STATE_BOUNDARY@ then
                if phase~=@FETCH_STATE@ then pos=pos+raw:byte(#raw+1) end
                pc,op,arg=engine:@NEXT_METHOD@(pc)
                phase=@EXEC_STATE@
            else
                if phase~=@EXEC_STATE@ then pos=pos+raw:byte(#raw+1) end
                local returned=engine:@INVOKE_METHOD@(op,arg)
                if returned~=nil then return returned end
                phase=@FETCH_STATE@
            end
        end
    end
    return run(program,nil,inputargs)
    end
    result=entry()
    return ((table and table.unpack) or unpack)(result,1,result.n)
end)(...)
