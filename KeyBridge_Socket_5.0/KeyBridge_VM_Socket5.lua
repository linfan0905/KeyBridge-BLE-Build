-- KeyBridge VM Socket BLE Alpha 5.3: load on virtual Mac only. Absolute mode requires server 2.2.
if KeyBridgeVM and KeyBridgeVM.stop then KeyBridgeVM.stop() end
local K={}; KeyBridgeVM=K
local E,T,P=hs.eventtap.event,hs.eventtap.event.types,hs.eventtap.event.properties
local map = {KeyA=0,KeyS=1,KeyD=2,KeyF=3,KeyH=4,KeyG=5,KeyZ=6,KeyX=7,KeyC=8,KeyV=9,KeyB=11,KeyQ=12,KeyW=13,KeyE=14,KeyR=15,KeyY=16,KeyT=17,Digit1=18,Digit2=19,Digit3=20,Digit4=21,Digit6=22,Digit5=23,Equal=24,Digit9=25,Digit7=26,Minus=27,Digit8=28,Digit0=29,BracketRight=30,KeyO=31,KeyU=32,BracketLeft=33,KeyI=34,KeyP=35,Enter=36,KeyL=37,KeyJ=38,Quote=39,KeyK=40,Semicolon=41,Backslash=42,Comma=43,Slash=44,KeyN=45,KeyM=46,Period=47,Tab=48,Space=49,Backquote=50,Backspace=51,Escape=53,MetaRight=54,MetaLeft=55,ShiftLeft=56,AltLeft=58,ControlLeft=59,ShiftRight=60,AltRight=61,ControlRight=62,CapsLock=57,Fn=63,F17=64,NumpadDecimal=65,NumpadMultiply=67,NumpadAdd=69,NumLock=71,NumpadDivide=75,NumpadEnter=76,NumpadSubtract=78,F18=79,F19=80,NumpadEqual=81,Numpad0=82,Numpad1=83,Numpad2=84,Numpad3=85,Numpad4=86,Numpad5=87,Numpad6=88,Numpad7=89,F20=90,Numpad8=91,Numpad9=92,IntlYen=93,IntlRo=94,F5=96,F6=97,F7=98,F3=99,F8=100,F9=101,Lang2=102,F11=103,Lang1=104,F13=105,F16=106,F14=107,F10=109,F12=111,F15=113,Help=114,Home=115,PageUp=116,Delete=117,F4=118,End=119,F2=120,PageDown=121,F1=122,ArrowLeft=123,ArrowRight=124,ArrowDown=125,ArrowUp=126,IntlBackslash=10}
local reverse={}; for code,n in pairs(map) do reverse[n]=code end
local sides={[54]=16,[55]=8,[56]=2,[60]=4,[58]=32,[61]=64,[59]=1,[62]=8192}
local mods={[54]='cmd',[55]='cmd',[56]='shift',[60]='shift',[58]='alt',[61]='alt',[59]='ctrl',[62]='ctrl',[63]='fn'}
local url=hs.settings.get('KeyBridgeVM.address')
local socket,mode,session,lastAck,generation=nil,'local',nil,0,0
local tapStart,lastTap,cleanTap=nil,0,false
local held={}; local swallowed={}; local stopping=false
local mouseEnabled=hs.settings.get('KeyBridgeVM.mouseEnabled')~=false
local recenter=hs.settings.get('KeyBridgeVM.recenter')~=false
local speed=tonumber(hs.settings.get('KeyBridgeVM.speed21')) or 3.0
local acceleration=hs.settings.get('KeyBridgeVM.acceleration21')~=false
local savedPosition,warpTarget,warpTime=nil,nil,0
local pendingX,pendingY=0,0
local lastPosition=nil
local absoluteMode=hs.settings.get('KeyBridgeVM.absolute22')~=false
local area=tonumber(hs.settings.get('KeyBridgeVM.area22')) or 0.60
area=math.max(0.3,math.min(0.9,area))
local pendingAbsolute=nil
local sourceFrame=nil
local function clamp(v) return math.max(0,math.min(1,v)) end
local function mapPosition(p)
  local f=sourceFrame or hs.screen.primaryScreen():fullFrame()
  return {x=clamp((p.x-f.x-f.w*(1-area)/2)/(f.w*area)),y=clamp((p.y-f.y-f.h*(1-area)/2)/(f.h*area))}
end
local function center()
  local f=hs.mouse.getCurrentScreen():fullFrame()
  return {x=f.x+f.w/2,y=f.y+f.h/2}
end
local function outsideCenter(p)
  local f=hs.mouse.getCurrentScreen():fullFrame()
  return math.abs(p.x-(f.x+f.w/2))>f.w*0.22 or math.abs(p.y-(f.y+f.h/2))>f.h*0.22
end
local function warp(p)
  warpTarget=p;warpTime=hs.timer.secondsSinceEpoch()
  hs.mouse.absolutePosition(p);lastPosition=p
end
local function mouseStart()
  if not mouseEnabled then return end
  savedPosition=hs.mouse.absolutePosition();lastPosition=savedPosition
  if absoluteMode then sourceFrame=hs.screen.primaryScreen():fullFrame();pendingAbsolute=nil
  elseif recenter then warp(center()) end
end
local function mouseStop()
  pendingX,pendingY=0,0;lastPosition=nil;warpTarget=nil;pendingAbsolute=nil;sourceFrame=nil
  if savedPosition then local p=savedPosition;savedPosition=nil;if not absoluteMode then pcall(hs.mouse.absolutePosition,p) end end
end
local function now() return hs.timer.absoluteTime()/1e9 end
local function status(text) if K.menu then K.menu:setTitle(text) end end
local function parse(u)
  if type(u)~='string' then return end
  local host,token=u:match('^http://([%w%.%-]+:18765)/#([a-f0-9]+)$')
  if host and #token==48 then return 'ws://'..host..'/keys',token end
end
local token
local clientID=hs.settings.get('KeyBridgeVM.client24')
if type(clientID)~='string' or #clientID~=48 or not clientID:match('^[a-f0-9]+$') then
  clientID=(hs.execute('/usr/bin/openssl rand -hex 24') or ''):match('^([0-9a-f]+)')
  assert(clientID and #clientID==48,'KeyBridge VM: client ID generation failed')
  hs.settings.set('KeyBridgeVM.client24',clientID)
end
local sequence=tonumber(hs.settings.get('KeyBridgeVM.seq24')) or 0
local helloDeadline,helloNext=0,0
local ACK_TIMEOUT, HELLO_TIMEOUT = 10, 15
local lastFailure=nil
local probes={}
local function cancelProbes()
  local old=probes;probes={}
  for _,task in pairs(old) do pcall(function() task:terminate() end) end
end
local pingAt, rttEMA=nil,nil
local function send(d)
  if not socket or socket:status()~='open' then return false end
  d.token=token;d.sid=session
  local ok,result=pcall(function() return socket:send(hs.json.encode(d),false) end)
  if ok and result~=false and d.type=='ping' then pingAt=now() end
  return ok and result~=false
end
local function localMode(reason)
  if mode~='local' then send({type='release'});send({type='bye'}) end
  mode='local';pingAt=nil;rttEMA=nil;mouseStop();generation=generation+1;held={};lastTap=0;cleanTap=false
  cancelProbes();local old=socket;socket=nil;if old then pcall(function() old:close() end) end
  status('KB·本地');if reason then lastFailure=os.date('%Y-%m-%d %H:%M:%S')..' '..reason;print('KeyBridge VM Socket BLE Alpha 5.3: '..lastFailure);hs.alert.show(reason) end
end
-- Socket BLE: no shared file or polling. Local proxy handles AES-GCM.
local transport='ble'
local function tcpSocket(callback)
  local self={state='opening',queued=0}
  function self:status()
    if self.state=='open' and not self.sock:connected() then return 'closed' end
    return self.state
  end
  function self:close()
    if self.state=='closed' then return end
    self.state='closed';if self.watch then self.watch:stop() end
    if self.sock then self.sock:disconnect() end
  end
  function self:send(raw)
    if self:status()~='open' or #raw>4096 or self.queued>=64 then return false end
    self.queued=self.queued+1
    self.sock:write(raw..'\n',1,function() self.queued=math.max(0,self.queued-1) end)
    return true
  end
  self.sock=hs.socket.new(function(data)
    if self.state=='closed' then return end
    local line=data:gsub('\n$','')
    if self.state=='opening' then
      if line~='READY' then self:close();callback('fail','代理握手错误');return end
      self.state='open';callback('open')
    else callback('received',line) end
    if self.state~='closed' then self.sock:read('\n') end
  end)
  self.sock:setTimeout(12)
  assert(self.sock:connect('127.0.0.1',18767,function()
    if self.state~='closed' then self.sock:read('\n') end
  end),'VM 本地代理连接失败')
  local started=now()
  self.watch=hs.timer.doEvery(0.25,function()
    if self.state=='closed' then return end
    if (self.state=='open' and not self.sock:connected()) or (self.state=='opening' and now()-started>12) then
      self:close();callback('fail','Socket 代理断开或连接超时')
    end
  end)
  return self
end
local function makeSocket(endpoint,callback)
  if transport=='ble' then return tcpSocket(callback) end
  return hs.websocket.new(endpoint,callback)
end

local function connectVerified()
  if stopping or mode~='local' then return end
  local endpoint,tok=parse(url)
  if not endpoint then hs.alert.show('请先在 KB 菜单配置实体 Mac 地址');return end
  token=tok;sequence=sequence+1;hs.settings.set('KeyBridgeVM.seq24',sequence)
  session='vm-'..clientID..'-'..tostring(sequence)
  helloDeadline=now()+HELLO_TIMEOUT;helloNext=0
  mode='connecting';lastAck=now();generation=generation+1;local g=generation
  status('KB·连接中')
  local ok,obj=pcall(makeSocket,endpoint,function(kind,data)
    if g~=generation then return end
    if kind=='open' then
      helloNext=now()+0.8
      if not send({type='hello',client=clientID,seq=sequence}) then localMode('连接失败，已恢复本地') end
    elseif kind=='received' then
      local valid,m=pcall(hs.json.decode,data)
      if not valid or type(m)~='table' then localMode('无效响应，已恢复本地');return end
      if m.ok then
        if transport=='ble' and mode=='remote' and pingAt then
          local ms=(now()-pingAt)*1000;pingAt=nil
          rttEMA=rttEMA and (rttEMA*0.7+ms*0.3) or ms
          print(string.format('KeyBridge RTT: %.1f ms (EMA %.1f ms)',ms,rttEMA))
        end
        lastAck=now()
        if mode=='connecting' then
          if absoluteMode and mouseEnabled and not m.absoluteMouse then localMode('绝对坐标需要实体端 2.2');return end
          mode='remote';held={};status(absoluteMode and 'KB·实体·绝对' or 'KB·实体');mouseStart();hs.alert.show('实体 Mac · 键鼠转发')
        end
      elseif m.error then
        if mode=='connecting' and m.error=='已有控制端' then
          status('KB·等待旧连接释放')
        else localMode('KeyBridge: '..tostring(m.error)) end
      end
    elseif kind=='closed' or kind=='fail' then localMode((transport=='ble' and ('蓝牙中继：'..tostring(data or kind)) or ('WebSocket '..kind))..'，已恢复本地') end
  end)
  if ok and g==generation then socket=obj else if ok and obj then obj:close() end;localMode('连接失败，已恢复本地') end
end
-- Search only the saved private IPv4 address and its immediate neighbors.
-- A fresh HMAC challenge proves possession of the existing key before it is sent.
local function remoteMode()
  if stopping or mode~='local' then return end
  local _,tok=parse(url)
  if not tok then hs.alert.show('请先配置实体 Mac 地址');return end
  if transport=='ble' then connectVerified();return end
  local host=url:match('^http://([^:]+):')
  local a,b,c,d=host:match('^(%d+)%.(%d+)%.(%d+)%.(%d+)$')
  a,b,c,d=tonumber(a),tonumber(b),tonumber(c),tonumber(d)
  local candidates={host};local seen={[host]=true}
  local private=a and (a==10 or (a==192 and b==168) or (a==172 and b>=16 and b<=31))
  if private and c<=255 and d>=1 and d<=254 then
    local prefix=string.format('%d.%d.%d.',a,b,c)
    for off=1,8 do for _,n in ipairs({d-off,d+off}) do
      if n>=1 and n<=254 then local h=prefix..n;if not seen[h] then seen[h]=true;candidates[#candidates+1]=h end end
    end end
  end
  local nonce=(hs.execute('/usr/bin/openssl rand -hex 24') or ''):match('^([0-9a-f]+)')
  if not nonce or #nonce~=48 then hs.alert.show('无法生成验证随机数');return end
  local expected=hs.hash.hmacSHA256(tok,'KB23:'..nonce):lower()
  generation=generation+1;local g=generation
  mode='discovering';status('KB·查找中');local cursor,active=1,0
  local pump
  local function found(h)
    generation=generation+1;mode='local';cancelProbes()
    url='http://'..h..':18765/#'..tok;hs.settings.set('KeyBridgeVM.address',url)
    connectVerified()
  end
  pump=function()
    if g~=generation or mode~='discovering' then return end
    while active<4 and cursor<=#candidates do
      local h=candidates[cursor];cursor=cursor+1;active=active+1
      local task=hs.task.new('/usr/bin/curl',function(code,out,err)
        if g~=generation then return end
        probes[h]=nil;active=active-1
        if code==0 and (out or ''):lower():match('^%s*(%x+)%s*$')==expected then found(h);return end
        pump()
      end,{'--noproxy','*','--fail','--silent','--connect-timeout','2','--max-time','4','http://'..h..':18765/kb23/'..nonce})
      if task then probes[h]=task;if not task:start() then probes[h]=nil;active=active-1 end else active=active-1 end
    end
    if active==0 and cursor>#candidates then localMode('找不到已配对的 Mac：请确认同一网络及实体端2.3或以上') end
  end
  pump()
end
function K.setTransport(v)
  localMode();transport=v;hs.alert.show(v=='ble' and 'Socket BLE（先启动双端及 VM 代理）' or 'Wi-Fi 模式')
end
function K.copyAddress()
  if parse(url) then hs.pasteboard.setContents(url);hs.alert.show('已复制保存的完整地址') end
end
function K.useIP(ip)
  local _,tok=parse(url)
  if not tok or type(ip)~='string' or not ip:match('^%d+%.%d+%.%d+%.%d+$') then return false end
  localMode();url='http://'..ip..':18765/#'..tok;hs.settings.set('KeyBridgeVM.address',url);return true
end
function K.toggle() if mode=='local' then remoteMode() else localMode('虚拟 Mac · 本地键鼠') end end
function K.configure()
  local b,v=hs.dialog.textPrompt('KeyBridge VM','粘贴实体 Mac 的完整 V2 地址（包含 # 密钥）',url or '', '保存','取消')
  if b~='保存' then return end
  v=v:match('^%s*(.-)%s*$');if not parse(v) then hs.alert.show('地址格式不正确，需要完整 V2 地址');return end
  localMode();url=v;hs.settings.set('KeyBridgeVM.address',v);hs.alert.show('已保存，下次无需输入')
end
local directIME=hs.settings.get('KeyBridgeVM.directIME')==true
K.menu=hs.menubar.new();status('KB·本地')
K.menu:setMenu(function() return {{title='切换本地 / 实体 Mac',fn=K.toggle},{title='最近连接记录：'..(lastFailure or '无异常'),disabled=true},{title='配置实体 Mac 地址',fn=K.configure},{title='复制已保存完整地址',fn=K.copyAddress},{title='Cmd+空格直接轮换（需实体端登记输入法）',checked=directIME,fn=function() directIME=not directIME;hs.settings.set('KeyBridgeVM.directIME',directIME) end},{title='转发鼠标（下次连接生效）',checked=mouseEnabled,fn=function() localMode();mouseEnabled=not mouseEnabled;hs.settings.set('KeyBridgeVM.mouseEnabled',mouseEnabled) end},{title='绝对坐标模式（取消则恢复相对模式）',checked=absoluteMode,fn=function() localMode();absoluteMode=not absoluteMode;hs.settings.set('KeyBridgeVM.absolute22',absoluteMode) end},{title='中央映射区域（屏幕宽高百分比）',menu=(function() local a={};for _,v in ipairs({0.3,0.4,0.5,0.6,0.7,0.8,0.9}) do local n=v;a[#a+1]={title=string.format('%d%%',n*100),checked=area==n,fn=function() localMode();area=n;hs.settings.set('KeyBridgeVM.area22',n) end} end;return a end)()},{title='边缘自动回中（仅相对模式）',checked=recenter,fn=function() localMode();recenter=not recenter;hs.settings.set('KeyBridgeVM.recenter',recenter) end},{title='动态加速',checked=acceleration,fn=function() acceleration=not acceleration;hs.settings.set('KeyBridgeVM.acceleration21',acceleration) end},{title='鼠标速度',menu=(function() local a={};for _,v in ipairs({0.5,0.75,1,1.25,1.5,2,3,4,5,6,8}) do local n=v;a[#a+1]={title=tostring(n)..'×',checked=speed==n,fn=function() speed=n;hs.settings.set('KeyBridgeVM.speed21',n) end} end;return a end)()},{title='连接方式',menu={{title='Wi-Fi（原有方式）',checked=transport=='wifi',fn=function() K.setTransport('wifi') end},{title='Socket BLE（无共享目录）',checked=transport=='ble',fn=function() K.setTransport('ble') end}}},{title='紧急恢复本地',fn=function() localMode('已恢复本地') end},{title='右下角锁定虚拟 Mac（本地模式）',checked=hs.settings.get('KeyBridgeVM.corner28')~=false,fn=function() K.setCornerEnabled(hs.settings.get('KeyBridgeVM.corner28')==false) end},{title='右下角灵敏度',menu=K.cornerOptions()},{title='停止 VM 桥接',fn=function() K.stop() end}} end)
-- Kana is already remapped by iPad hidutil to ANSI Backquote (50).
-- A short unmodified tap switches mode; long press emits one original key.
local kanaPress=nil
local KANA_MARK=260501
local function handle(e)
  local t,n=e:getType(),e:getKeyCode();local f=e:getFlags();local flags={cmd=f.cmd==true,ctrl=f.ctrl==true,alt=f.alt==true,shift=f.shift==true}
  local down=t==T.keyDown
  if t==T.flagsChanged then
    if sides[n] and e.rawFlags then down=(e:rawFlags() & sides[n])~=0
    elseif mods[n] then down=f[mods[n]]==true
    elseif n==57 then down=(e:rawFlags() & 65536)~=0
    else return false end
  end
  -- Emergency escape (not sent remotely). Swallow its release as well.
  if n==53 and down and flags.ctrl and flags.alt and not flags.cmd then
    if mode~='local' then swallowed[n]=true;localMode('紧急恢复本地');return true end
  end
  if swallowed[n] then if not down then swallowed[n]=nil end;return true end
  if n==50 and (t==T.keyDown or t==T.keyUp) then
    if e:getProperty(P.eventSourceUserData)==KANA_MARK then return false end
    if down and kanaPress then return true end -- suppress hardware repeats
    if not down and kanaPress then
      local press=kanaPress;kanaPress=nil
      if press.generation~=generation or press.mode~=mode then return true end
      if now()-press.time<0.45 and not press.used then
        K.toggle()
      elseif not press.used then
        if mode=='remote' then
          local plain={cmd=false,ctrl=false,alt=false,shift=false}
          if not send({type='key',code='Backquote',down=true,mods=plain}) or not send({type='key',code='Backquote',down=false,mods=plain}) then localMode('发送失败，已恢复本地') end
        elseif mode=='local' then
          for _,d in ipairs({true,false}) do
            E.newKeyEvent({},50,d):setProperty(P.eventSourceUserData,KANA_MARK):post()
          end
        end
      end
      return true
    end
    if down and not flags.cmd and not flags.ctrl and not flags.alt and not flags.shift and not f.fn then
      if e:getProperty(P.keyboardEventAutorepeat)==1 then return true end
      kanaPress={time=now(),mode=mode,generation=generation,used=false};cleanTap=false;lastTap=0
      return true
    end
  elseif kanaPress then kanaPress.used=true end
  -- Right Command double tap, with no other key in between.
  if n==54 and t==T.flagsChanged then
    if down then tapStart=now();cleanTap=not(flags.ctrl or flags.alt or flags.shift)
    elseif cleanTap and tapStart and now()-tapStart<0.45 then
      local tm=now();cleanTap=false
      if tm-lastTap<0.55 then
        lastTap=0
        -- First send the final release if already in remote mode.
        local was=mode;K.toggle();return was=='remote'
      end
      lastTap=tm
    else cleanTap=false;lastTap=0 end
  else cleanTap=false;lastTap=0 end
  if mode~='remote' then return false end
  local c=reverse[n];if not c then return false end
  if n==57 and t==T.flagsChanged then
    -- Caps Lock toggles locally as a status event; send a complete tap.
    if not send({type='key',code=c,down=true,mods=flags}) or not send({type='key',code=c,down=false,mods=flags}) then localMode('发送失败，已恢复本地');return false end
    return true
  end
  local rep=t==T.keyDown and e:getProperty(P.keyboardEventAutorepeat)==1
  if not send({type='key',code=c,down=down,mods=flags,['repeat']=rep,imeDirect=directIME}) then localMode('发送失败，已恢复本地');return false end
  held[n]=down or nil
  return true
end
K.tap=hs.eventtap.new({T.keyDown,T.keyUp,T.flagsChanged},function(e)
  local ok,result=pcall(handle,e);if ok then return result end
  localMode('键盘桥接出错，已恢复本地');print('KeyBridgeVM: '..tostring(result));return false
end):start()
-- Mouse movement is batched at 60 Hz; button events flush first to preserve ordering.
local function flushMouse()
  if mode~='remote' then pendingX,pendingY=0,0;pendingAbsolute=nil;return true end
  if absoluteMode then
    if not pendingAbsolute then return true end
    local p=pendingAbsolute;pendingAbsolute=nil;return send({type='absolute',x=p.x,y=p.y})
  end
  if pendingX==0 and pendingY==0 then return true end
  local x,y=pendingX,pendingY;pendingX,pendingY=0,0
  return send({type='move',dx=math.max(-4999,math.min(4999,x)),dy=math.max(-4999,math.min(4999,y))})
end
local motion={[T.mouseMoved]=true,[T.leftMouseDragged]=true,[T.rightMouseDragged]=true,[T.otherMouseDragged]=true}
local buttonMap={[T.leftMouseDown]={0,true},[T.leftMouseUp]={0,false},[T.rightMouseDown]={2,true},[T.rightMouseUp]={2,false},[T.otherMouseDown]={1,true},[T.otherMouseUp]={1,false}}
local function handleMouse(e)
  if mode~='remote' or not mouseEnabled then return false end
  local t=e:getType()
  if motion[t] then
    local p=e:location()
    if absoluteMode then
      pendingAbsolute=mapPosition(p)
      -- Let ordinary pointer movement update the guest cursor; suppress local dragging/clicks.
      return t~=T.mouseMoved
    end
    if warpTarget and now()-warpTime<0.12 and math.abs(p.x-warpTarget.x)<2 and math.abs(p.y-warpTarget.y)<2 then warpTarget=nil;lastPosition=p;return true end
    warpTarget=nil
    local dx=e:getProperty(P.mouseEventDeltaX) or 0
    local dy=e:getProperty(P.mouseEventDeltaY) or 0
    -- Some virtual devices supply absolute positions rather than relative deltas.
    if dx==0 and dy==0 and lastPosition then dx=p.x-lastPosition.x;dy=p.y-lastPosition.y end
    lastPosition=p
    local gain=speed
    if acceleration then
      local magnitude=math.sqrt(dx*dx+dy*dy)
      gain=gain*(1+math.min(1.0,math.max(0,(magnitude-2)/24)))
    end
    pendingX=pendingX+dx*gain;pendingY=pendingY+dy*gain
    if recenter and outsideCenter(p) and now()-warpTime>0.045 then warp(center()) end
    return true
  end
  if absoluteMode and buttonMap[t] then pendingAbsolute=mapPosition(e:location()) end
  if not flushMouse() then localMode('鼠标连接失败，已恢复本地');return false end
  if t==T.scrollWheel then
    local x=e:getProperty(P.scrollWheelEventPointDeltaAxis2) or 0
    local y=e:getProperty(P.scrollWheelEventPointDeltaAxis1) or 0
    if x==0 and y==0 then x=(e:getProperty(P.scrollWheelEventDeltaAxis2) or 0)*10;y=(e:getProperty(P.scrollWheelEventDeltaAxis1) or 0)*10 end
    if not send({type='wheel',dx=x,dy=y}) then localMode('滚动发送失败，已恢复本地');return false end
    return true
  end
  local b=buttonMap[t]
  if b then
    if not send({type='button',button=b[1],down=b[2]}) then localMode('鼠标发送失败，已恢复本地');return false end
    return true
  end
  return false
end
K.mouseTap=hs.eventtap.new({T.mouseMoved,T.leftMouseDragged,T.rightMouseDragged,T.otherMouseDragged,T.leftMouseDown,T.leftMouseUp,T.rightMouseDown,T.rightMouseUp,T.otherMouseDown,T.otherMouseUp,T.scrollWheel},function(e)
  local ok,result=pcall(handleMouse,e)
  if ok then return result end
  localMode('鼠标桥接出错，已恢复本地');print('KeyBridgeVM mouse: '..tostring(result));return false
end):start()
local lastBLEMouse=0
K.mouseTimer=hs.timer.doEvery(1/60,function()
  if mode=='remote' then
    if transport=='ble' then
      local interval=(rttEMA and rttEMA>160) and 0.064 or ((rttEMA and rttEMA>90) and 0.032 or 0)
      if now()-lastBLEMouse<interval or (socket and socket.queued and socket.queued>3) then return end
    end
    lastBLEMouse=now()
    if not flushMouse() then localMode('鼠标连接失败，已恢复本地');return end
    -- Check actual cursor position too, including when movement events stop at an edge.
    if mouseEnabled and not absoluteMode and recenter and now()-warpTime>0.10 then
      local ok,err=pcall(function()
        local p=hs.mouse.absolutePosition()
        if outsideCenter(p) then warp(center()) end
      end)
      if not ok then localMode('游标回中出错，已恢复本地');print(tostring(err)) end
    end
  end
end)
K.timer=hs.timer.doEvery(1,function()
  if mode=='local' or mode=='discovering' then return end
  if hs.eventtap.isSecureInputEnabled() then localMode('安全输入已开启，恢复本地');return end
  if mode=='connecting' then
    if now()>helloDeadline then localMode('连接超时或已有其他控制端，已恢复本地');return end
    if socket and socket:status()=='open' and now()>=helloNext then
      helloNext=now()+0.8
      if not send({type='hello',client=clientID,seq=sequence}) then localMode('连接失败，已恢复本地') end
    end
    return
  end
  if now()-lastAck>ACK_TIMEOUT then localMode(string.format('心跳超时（%.1f秒无响应），已恢复本地',now()-lastAck));return end
  if mode=='remote' and (transport~='ble' or not pingAt) and not send({type='ping'}) then localMode('连接断开，已恢复本地') end
end)
-- Replace the previous global lower-left timer, including when loaded from init.lua.
if vmBottomLeftLock then
  pcall(function() vmBottomLeftLock:stop() end)
  vmBottomLeftLock=nil
end
-- Use the full frame of the screen under the cursor, not the usable desktop.
local cornerSince=nil
local cornerArmed=false
local cornerGeneration=nil
local cornerScreen=nil
local cornerEnabled=hs.settings.get('KeyBridgeVM.corner28')~=false
local cornerSize=tonumber(hs.settings.get('KeyBridgeVM.cornerSize28')) or 160
local cornerDelay=tonumber(hs.settings.get('KeyBridgeVM.cornerDelay28')) or 0.45
local function resetCorner()
  cornerSince=nil;cornerArmed=false;cornerGeneration=nil;cornerScreen=nil
end
function K.setCornerEnabled(v)
  cornerEnabled=v==true;resetCorner()
  hs.settings.set('KeyBridgeVM.corner28',cornerEnabled)
end
function K.cornerOptions()
  local a={}
  for _,v in ipairs({100,130,160,200}) do
    local n=v;a[#a+1]={title=n..' 点感应范围',checked=cornerSize==n,fn=function() cornerSize=n;hs.settings.set('KeyBridgeVM.cornerSize28',n);resetCorner() end}
  end
  a[#a+1]={title='-'}
  for _,v in ipairs({0.30,0.45,0.65,0.90}) do
    local n=v;a[#a+1]={title=string.format('停留 %.2f 秒',n),checked=cornerDelay==n,fn=function() cornerDelay=n;hs.settings.set('KeyBridgeVM.cornerDelay28',n);resetCorner() end}
  end
  return a
end
local function checkCorner()
  if not cornerEnabled or mode~='local' then resetCorner();return end
  local screen=hs.mouse.getCurrentScreen()
  if not screen then resetCorner();return end
  local f=screen:fullFrame()
  local p=hs.mouse.absolutePosition()
  local id=screen:id()
  if cornerGeneration~=generation or cornerScreen~=id then
    resetCorner();cornerGeneration=generation;cornerScreen=id
  end
  local x,y=f.x+f.w-p.x,f.y+f.h-p.y
  local size=math.min(cornerSize,f.w*0.22,f.h*0.25)
  -- Small tolerance for virtual pointer coordinates at the outer boundary.
  local inside=x>=-8 and y>=-8 and x<=size and y<=size
  if not inside then
    cornerSince=nil
    if x>size+20 or y>size+20 then cornerArmed=true end
    return
  end
  local buttons=hs.eventtap.checkMouseButtons()
  if buttons.left or buttons.right or buttons.middle then cornerSince=nil;return end
  if not cornerArmed then return end
  local t=now()
  if not cornerSince then cornerSince=t;return end
  if t-cornerSince>=cornerDelay then
    cornerArmed=false;cornerSince=nil
    hs.caffeinate.lockScreen()
  end
end
K.cornerTimer=hs.timer.doEvery(0.05,function()
  local ok,err=pcall(checkCorner)
  if not ok then K.cornerTimer:stop();resetCorner();print('KeyBridge corner: '..tostring(err));hs.alert.show('右下角检测出错，已暂停') end
end)
function K.stop() stopping=true;if K.cornerTimer then K.cornerTimer:stop() end;localMode();if K.tap then K.tap:stop() end;if K.mouseTap then K.mouseTap:stop() end;if K.mouseTimer then K.mouseTimer:stop() end;if K.timer then K.timer:stop() end;if K.menu then K.menu:delete() end end
hs.alert.show('KeyBridge VM Socket BLE Alpha 5 已启动 · 默认本地模式')
if not parse(url) then K.configure() end
