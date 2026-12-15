# Reverse engineering of a DOS app
2026-12-12

![DOSBox debugger](uploads/demo96_debug.png)

There is a [demo](https://demozoo.org/productions/136972/)
from the MS-DOS era featuring a 3D bouncing yellow duck. The effect itself seems not complicated,
but there's something *je ne sais quoi* about the object's bouncing and spinning that is weirdly satisfying,
and I couldn't reproduce it.
Which brought me to the idea that I could capture the object's coordinates directly from the running DOS app and then
replay them in my code. And write a blog article about it, so you can perform reasoning extraction, train models,
watch and learn, Netflix and chill, and just have fun.

The 3D object is stored in the file DUCK1.GVO, and I didn't even get a chance to reverse-engineer it because
the demo's NFO file had a reference to the GFXFX3 Inertia 3D engine, which contained a description
of the GVO file format. The object is tiny, with 271 vertices and 537 triangular faces.

From my humble experience in demo-making, the assembly code was organized into subroutines that were invoked using
the CALL and RET instructions, and the arguments were passed in registers or pushed onto the stack.
We will try to capture all the calls and build a hierarchy of them.

For running DOS apps, there is a great open source emulator, DOSBox, available both
in C++ (dosbox-debug) and Java (jDosBox).
It has a built-in debugger, video capture, and code that we can adjust however we like.

Start with the simple. Instrument jDosBox by adding a static call `CT.call();`
to the following instruction handlers:

- jdos.cpu.core_normal.Prefix_none /* CALL Ap */ - CT.call(0x9A); // 0x9A call far
- jdos.cpu.core_normal.Prefix_none /* CALL Jw */ - CT.call(0xE8); // 0xE8 call direct
- jdos.cpu.core_normal.Prefix_none /* CALL Ev */ - CT.call(0xFF2); // 0xFF call reg
- jdos.cpu.core_normal.Prefix_none /* CALL Ep */ - CT.call(0xFF3); // 0xFF call mem

```java
record Event(int id, int cs, int ip, int ss, int sp, int sv) {
  @Override
  public String toString() {
    return String.format("sp:%04X:%04X ip:%04X:%04X s:%04X code:%3X", ss, sp, cs, ip, sv, id);
  }
}
static Map<Event, List<Event>> events = new LinkedHashMap<>();
static long nanoTime;
static void reset() {
  events.clear();
}
static void save(int id) {
  int cs = CPU_Regs.reg_csVal.word();
  int ip = CPU_Regs.reg_ip();
  int ss = CPU_Regs.reg_ssVal.word();
  int sp = CPU_Regs.reg_esp.word();
  int sv = CPU.CPU_Peek16(0);
  Event event = new Event(id, cs, ip, ss, sp, sv);
  events.computeIfAbsent(new Event(0, 0, ip, 0, 0, sv), a -> new ArrayList<>()).add(event);
}
static void print() {
  System.out.println(LocalTime.now() + ", calls " + events.size());
}
public static void call(int id) {
  save(id);
  long nn = System.nanoTime();
  if (nn > nanoTime) {
    nanoTime = nn + 1_000_000_000L; // 1s
    print();
    reset();
  }
}
```

Ip is the IP register (the address) of the subroutine, and the stack value sv contains the IP address of the caller.
We need both because different addresses can call the same subroutine, and the same address
can call different subroutines through register/memory values.

Bouncing duck part. 220-260 unique calls per second, seems legit.

```
17:48:44.718397053, calls 253
17:48:45.718117980, calls 227
17:48:46.718463878, calls 247
17:48:47.717918388, calls 234
17:48:48.718282967, calls 259
```

Made some verifications to see which values remain the same in each list.
As expected, they are id (the code is static and the opcode remains the same) and cs, so we can drop them.
The stack pointer sp goes up and down a bit.

This is where I lost a few hours trying to understand why the IP addresses in jDosBox and dosbox-debug differ.
The reason was the dynamic core, which changes the order of the opcodes and even modifies them.
This is not suitable for such delicate debugging.
I've added the setting `core=normal` to dosbox.conf and corrected the text above.

Another thing in the instruction flow is interrupts. They can be triggered by devices
(sound card, timer) and cause subroutines to be called in unpredictable places.
They need to be tracked too, together with the software INT opcode.

- jdos.cpu.core_normal.Prefix_none /* IRET */ - CT.call(0xCF); // 0xCF iret
- jdos.cpu.core_normal.Prefix_none /* INT Ib */ - CT.call(0xCD); // 0xCD int
- jdos.cpu.CPU.CPU_HW_Interrupt - CT.call(0xCD1); // hw int

Note: for INT and CALL, the CT.call instrumentation must be added after the opcode action,
but for RET/IRET, it must be added before the action to keep the registers paired and the stack contents the same.

```java
static int intCounter;
static void save(int id) {
  if (id == 0xCD || id == 0xCD1) {
    intCounter++;
    return;
  }
  if (id == 0xCF) {
    intCounter--;
    return;
  }
}
static void print() {
  System.out.println(LocalTime.now() + ", calls " + events.size() + ", ints " + intCounter);
}
```

A simple test to check whether INTs and IRETs match. And they don't, there are more IRETs than INTs.

```
10:12:18.842034116, calls 253, ints -228193
10:12:19.841841836, calls 230, ints -229253
10:12:20.841583884, calls 253, ints -230313
10:12:21.841601677, calls 246, ints -231373
10:12:22.842111552, calls 259, ints -232433
```

Switched to dosbox-debug, set a breakpoint on one of the IRETs, and made a step.

```
0257:3D09  0187A043  add  [bx+43A0],ax
0257:3D0D  7305      jnc  00003D14 ($+5)
0257:3D0F  9C        pushf
0257:3D10  FF9F9643  call far word [bx+4396]
0257:3D14  83C30E    add  bx,000E
0257:3D17  E2E5      loop 00003CFE ($-1b)
```

Oh ok, I see what you did there. Unlike a far CALL, an INT saves the flags on the stack, and this code
enters the subroutine with PUSHF+CALLF and exits with IRET. I guess we should treat CALLs and INTs
equally from now on. Some more instrumentation.

- jdos.cpu.core_normal.Prefix_none /* RETN Iw */ - CT.call(0xC2); // 0xC2 ret
- jdos.cpu.core_normal.Prefix_none /* RETN */ - CT.call(0xC3); // 0xC3 ret
- jdos.cpu.core_normal.Prefix_none /* RETF Iw */ - CT.call(0xCA); // 0xCA ret
- jdos.cpu.core_normal.Prefix_none /* RETF */ - CT.call(0xCB); // 0xCB ret

Another few hours lost, and then I found this. The inside-out far CALL through IRET. Demotivating.

```
058D:05F7  0E        push cs
058D:05F8  680C06    push 060C
058D:05FB  FF365104  push word [0451]
058D:05FF  FF364904  push word [0449]
058D:0603  FF364704  push word [0447]
058D:0607  8E1E4104  mov  ds,[0441]
058D:060B  CF        iret
058D:060C  <-- continue, this is where the stack is pointing
```

Despite the issues, there is hope that most of the calls follow the convention and can be traced.

From brief observations, events with SS < 0x100 belong to the weird code, either DOSBox itself
or a memory manager with its own stack.

This new code saves INTs/CALLs in intStack, saves the CALL in the calls map if the RET corresponds
to the CALL in intStack (equal SS:SP), and, if not, tries to fix missing data by discarding stack elements
with the same SS and a lower SP.

```java
static Deque<Event> intStack = new ArrayDeque<>();
record EventPair(Event caller, Event sub){}
static Map<EventPair, Integer> calls = new HashMap<>();
static void saveCall(Event caller, Event sub) {
  if (caller == null) caller = new Event(0, 0, 0, 0, 0, 0);
  caller = new Event(0, caller.cs, caller.ip, 0, 0, caller.sv);
  sub = new Event(0, sub.cs, sub.ip, 0, 0, sub.sv);
  EventPair pair = new EventPair(caller, sub);
  calls.put(pair, calls.getOrDefault(pair, 0) + 1);
}
static void reset() {
  calls.clear();
}
static Set<Integer> CALLS = Set.of(0x9A, 0xE8, 0xFF2, 0xFF3, 0xCD, 0xCD1);
static Set<Integer> RETS = Set.of(0xC2, 0xC3, 0xCA, 0xCB, 0xCF);
static void save(int id) {
  int cs = CPU_Regs.reg_csVal.word();
  int ip = CPU_Regs.reg_ip();
  int ss = CPU_Regs.reg_ssVal.word();
  int sp = CPU_Regs.reg_esp.word();
  int sv = CPU.CPU_Peek16(0);
  if (CALLS.contains(id)) {
    if (ss < 0x100) return;
    intStack.push(new Event(id, cs, ip, ss, sp, sv));
    return;
  }
  if (RETS.contains(id)) {
    if (ss < 0x100) return;
    while (!intStack.isEmpty()) {
      Event caller = intStack.pop();
      if (caller.ss == ss && caller.sp == sp) {
        saveCall(intStack.peek(), caller);
        return;
      }
      if (caller.ss != ss || (caller.ss == ss && caller.sp > sp)) {
        intStack.push(caller);
        break;
      }
    }
  }
}
static void print() {
  for (EventPair pair : calls.keySet()) System.out.println(pair.caller() + " " + pair.sub() + " " + calls.get(pair));
}
```

And the result is:

```
ip:0237:153F s:4E0E ip:0277:0E8A s:0F78 12
ip:0247:0BCC s:0309 ip:0247:062A s:0CA3 14370
ip:0297:472E s:15AC ip:0297:464B s:4742 55
ip:0247:0BCC s:0309 ip:F000:FEA5 s:0250 2
```

Almost good. Now, to organize the data visually, we will connect the edges into a tree.
Not writing the code here, any chatbot can do it.

```
0207:03E8 ─┬─    68 0207:1E11 ─┬─    68 0207:1B34
           │                   └─    68 0237:808B
           ├─    68 0207:277E ───  1088 0207:2735 ───  1088 0207:2694
           ├─   136 0237:0100 ─┬─   136 0237:756C
           │                   ├─ 17150 0247:0AE0 ─── 16994 0247:04AD
           │                   ├─ 18052 0247:0BCC ─┬─ 17865 0247:04AD
           │                   │                   └─ 17865 0247:062A
           │                   └─   815 0247:3ED8 ─┬─   813 0247:3559
           │                                       ├─   347 0247:35ED
           │                                       ├─   347 0247:3D0F
           │                                       └─   347 0247:3DB9
           ├─   137 0237:49DB ─┬─  1233 0237:00A4
           │                   ├─   137 0237:077A ─┬─   274 0297:329E
           │                   │                   └─   274 0297:32C8
           │                   ├─    68 0237:0EB2 ─┬─    69 0237:7741
           │                   │                   ├─    69 0237:78FF
           │                   │                   └─ 18228 0297:3F18
           │                   ├─    69 0237:153F ─┬─    68 0237:7741
           │                   │                   ├─    68 0237:78FF
           │                   │                   ├─ 11939 0237:79BC
           │                   │                   └─ 18217 0297:3F18
           │                   ├─   205 0237:764A
           │                   ├─   137 0237:7A15
           │                   ├─   137 0237:7C7A
           │                   ├─   137 0237:7E1F
           │                   ├─    68 0297:3E1D
           │                   ├─   411 0297:3E35
           │                   └─   274 0297:48E9
           ├─   132 0237:514A
           ├─   136 0237:51AB
           ├─    68 0237:59F4
           ├─    68 0237:6EEC ─┬─   748 0297:329E
           │                   ├─   136 0297:32C8
           │                   ├─   204 0297:332E
           │                   └─    68 0297:336F
           ├─    68 0237:7068
           ├─    68 0257:1594 ─┬─    68 0297:3F64
           │                   └─    68 0297:472E ───    68 0297:464B
           ├─    68 0257:18DD
           ├─   272 0277:13DF
           ├─  1020 0297:329E
           ├─   272 0297:32C8
           ├─   408 0297:332E
           ├─    68 0297:336F
           ├─   396 0297:3E35
           ├─    68 0297:3F64
           └─   340 0297:4583 ───   340 0297:44B3
0267:1C62 ─┬─   280 0267:1A3A
           └─   280 0267:1A5D
0267:33C6 ───   244 0267:211E ───   244 0267:1C62
0277:0E8A ─┬─   147 0267:3507 ───   147 0267:22A4
           ├─    99 0267:3527 ───    99 0267:22BC
           ├─    57 0277:0E08 ─┬─   228 0277:0906 ─┬─   228 0267:33C6
           │                   │                   ├─    10 0267:33EA ───    10 0267:2152 ───    10 0267:1C62
           │                   │                   ├─   228 0277:0358
           │                   │                   ├─    13 0277:0835 ─┬─     1 0277:0497 ───     1 0267:3427 ───     1 0267:2186 ───     1 0267:1C62
           │                   │                   │                   ├─     4 0277:06C8
           │                   │                   │                   └─     8 0277:076A ─┬─     8 0267:335B ───     8 0267:208A ───     8 0267:1C62
           │                   │                   │                                       ├─     8 0267:33C6
           │                   │                   │                                       └─     8 0277:0358
           │                   │                   └─    17 0277:0858 ─┬─    17 0267:337E ───    17 0267:20E2 ───    17 0267:1C62
           │                   │                                       └─    17 0277:0358
           │                   ├─   684 0277:0DB2 ───     8 0277:0A23 ─┬─     8 0267:33C6
           │                   │                                       └─     8 0277:0358
           │                   └─   684 0277:0DF1
           └─   100 0277:151B
```

From this map, the structure of the code is more visible. We are looking for the computation-heavy parts.
The 3D object has 271 vertices and 537 faces, the code should contain something running at a frequency of 15-100 Hz
and with a ratio matching one of these numbers. And 0237:0EB2 fits perfectly with the ratio 18228/68=268,
which could be the number of vertices or the visible half of the faces.
And there is a similar looking 0237:153F next to it,
both are called by **0237:49DB**. Let's start the debugger and look at the code now.

- 0297:3F18 - 11 lines, divides dx:ax by shifting right
- 0237:79BC - 28 lines, dot product of vectors
- 0237:78FF - 62 lines, loop over vertices
- 0237:7741 - 113 lines, loop over vertices

The structure of subroutine 0237:49DB: it has two nested switches and no loops.
The repeating calls x2, x3, x9 are made one by one in the code.

```
0237:49DB
0237:4A58 call 00A4 x9
0237:4B74 call 077A
0237:4B8C call 0237:7C7A
0237:4BA5 call 0237:7E1F
0237:4BBE call 0297:3E35 x3
0237:4C69 call 0237:764A
0237:4CAA call 0297:3E1D
0237:4CC3 call 0237:764A
0237:4CE5 call 0297:48E9 x2
0237:4D06 call 0237:7A15
0237:4D6D switch [bp-44]
0237:4D74 case 0
0237:4D8E case 1
0237:4DA8 case 5
0237:4DC2 case 2
0237:4DC2 switch [bp-43]
0237:4DC9 case 0 [bp-43]
0237:4DD9 call 0EB2
0237:4DE2 case 1 [bp-43]
0237:4DFB case 2 [bp-43]
0237:4E0B call 153F
0237:4E14 case 3 [bp-43]
0237:4E2E case 3
0237:4E99 case 4

0237:0EB2
0237:0ED4 call 0237:7741
0237:0FBE call 0237:78FF
0237:10CA call 0297:3F18
0237:1169 loop over faces

0237:153F
0237:158E loop over vertices
0237:15FF call 0237:79BC
0237:1658 loop over vertices
0237:166B call 0237:7741
0237:1758 call 0237:78FF
0237:1877 call 0297:3F18
0237:1975 loop over faces
```

The dot product is probably used for illumination, but let's verify it. The result is being added
to [bp-36] and is then capped between 1 and 3F. Let's cap it at 0F and see the difference.

`sm 237:1636 f` - yes, the duck is now bright yellow.

The rotation is probably in one of the vertex loops, maybe combined with the projection.
In 0EB2 there is no loop, and in 153F we are already calculating the dot product.
It must be earlier. Let's skim through the remaining calls.

- 0237:00A4 - 12 lines, 16.16 fixed-point multiply
- 0237:077A - a bunch of x87 floating-point stuff
- 0237:7C7A - fixed-point MULs, no loop
- 0237:7E1F - MULs, no loop
- 0297:3E35 - 25 lines, 32-bit multiply
- 0237:764A - dot product of 1 vector with 3 others
- 0297:3E1D - 9 lines, byte array copy
- 0297:48E9 - 7 lines, byte array fill
- 0237:7A15 - loop over faces

```
0207:071D loop
0207:0739 call 0297:3E35 x3 \ x2
0207:0765 call 0237:514A    /
0207:07CE call 0237:51AB x2
0207:07F9 call 0237:7068
0207:0819 call 0297:4583 x2
0207:0853 call 0297:329E x3
0207:088C call 0297:336F
0207:0891 call 0297:32C8
0207:08A8 call 0297:329E x2 \ x3
0207:08BE call 0297:32C8    /
0207:0934 call 0297:329E \ x3
0207:093F call 0297:332E /
0207:097C call 0237:59F4
0207:098F call 0297:329E \
0207:099A call 0297:332E | x3
0207:099F call 0297:4583 /
0207:09E9 call 0237:6EEC
0207:09F8 call 0237:49DB x2
```

Still no leads. I have no idea what I'm doing.

- 0297:329E - 24 lines, push 6-byte real floating-point onto the x87 stack (fldt)
- 0297:32C8 - 27 lines, pop 6-byte real floating-point from the x87 stack (fstpt)
- 0297:332E - 7 lines, pop 4-byte integer from the x87 stack (fistp)

I didn't find a vertex loop before 0207:09F8, but during three days of debugging, I almost became native
to this routine and can start manually decompiling it back into source code. I will try to see if
maybe the rotation is made *after* the draw.

One more day of hitting the wall.

By the way, there is a useful feature of DOSBox that I didn't know about. Using the `iv` command, one can give a name
to a memory address. If one finds out that ss:[bp-36] is illumination, the command `iv ss:3DC2 lum`
will rename the addresses in the debugger, improving readability. The DOSBox developers didn't make a command
to reset these aliases, so either write it yourself in debug.cpp or restart DOSBox when needed.

Anyway, the more I look, the more it feels that 0237:49DB is the right subroutine. It contains
the good vertex/face ratio and the confirmed illumination computation. The light source vector
for the dot product is located at [[bp-32]*0C+7E], which is DS:88F2+7E for the first (zeroth) light.
This is the code, 88F2 is the data structure, and 8886 is something else.

```
0207:09EE  BFF288              mov  di,88F2
0207:09F1  1E                  push ds
0207:09F2  57                  push di
0207:09F3  BF8688              mov  di,8886
0207:09F6  1E                  push ds
0207:09F7  57                  push di
0207:09F8  9ADB493702          call 0237:49DB
```

What if we disable the call?

`sm 0207:09F8 90 90 90 90 90` - the duck disappeared, leaving only the shadow.

Now this explains a lot at once: how the shadow is made, why there are two calls to 0237:49DB,
and why the 137 calls are split into 68+69 across different branches. Eventually, the second call has a similar
structure but different DS:DI addresses, and I probably want to look inside it and find more
clues and map more offsets besides 7E for lights.

But let's first take a quick look at the Inertia engine docs, maybe there are some hints.

And this was a good idea because both structures were perfectly documented.
But the structure in the docs differed from the demo, and it still required some manual verification.
For example, in the demo, the number of lights is a word right after ViewObject.WinMaxY,
but there is no light count in the docs.

```
DS:8886: VectorObject
00 2: vertex n Num_Verticies
02 2: faces n Num_Polygons
04 4: addr[vert_i * 4] boolean flags
08 4: addr Object_Definition
0C 4: addr World_Coords
10 4: addr Screen_Coords
14 4: addr[vert_i * 6] Vertex_Normals
18 4: addr Polygon_Normals
1C 4: addr Polygons
20 4: addr CullList
24 4: addr Texture_Coords
28 1: Surface
29 1: Shading
2A 1: IBuffer : Byte
2B 4: Radius : Longint
2F 6: xAngle, yAngle, zAngle : Word
35 4*12: Orientation : Matrix4x3 - 35 39 3D 41 45 49 4D 51 55 59 5D 61
65 1: zClip : Boolean
66 1: Transparent : Boolean
67 1: Cull : Boolean
68: CorrectCount : Integer
68: MaxZ : Longint
```

What about the ViewObject? The address of the light sources is calculated right before
the dot product, and it is [[bp-32]*0C+7E].
The matrix is calculated somewhere nearby, I forgot the exact place, but wrote down its offset 0xDE.
And if we can trust the docs, there is no other data between the lights and the view matrix,
which gives us an (0xDE-0x7E)/0x0C=8 light limit.

```
DS:88F2: ViewObject
7E 4*3*8 Lights
DE 4*12 Camera
```

We need to save the view matrix, the lights, and the matrix for the object.

The view matrix often looks like 0x10000,0,0,0,0x10000,0,0,0,0x10000, which makes me think that it is
a 3x3 identity matrix with 16.16 fixed-point values, and the last three integers is a translation column,
together giving us the homogeneous transformation matrix widely used in 3D algebra.

The motion capture code will look something like this. The view identity matrix can be dropped,
reducing the camera data to translation only, and the object matrix can be dropped too, as it is
calculated from only three angles.

```java
StringBuilder stringBuilder = new StringBuilder(
  "caller,view,obj" +
  ",x,y,z,a1,a2,a3" +
  ",l1x,l1y,l1z,l2x,l2y,l2z,l3x,l3y,l3z,l4x,l4y,l4z,l5x,l5y,l5z,l6x,l6y,l6z,l7x,l7y,l7z,l8x,l8y,l8z" +
  ",m1,m2,m3,m4,m5,m6,m7,m8,m9,mx,my,mz\n");
int physAddr(int selector, int offset) {
  CPU.Descriptor descriptor = new CPU.Descriptor();
  if (!CPU.cpu.gdt.GetDescriptor(selector, descriptor)) throw new InternalError();
  return descriptor.GetBase() + offset;
}
public void save(int id) {
  int cs = CPU_Regs.reg_csVal.word();
  int ip = CPU_Regs.reg_ip();
  boolean render = cs == 0x0237 && ip == 0x49DB;
  boolean refraction = cs == 0x01F7 && ip == 0x366F;
  if (refraction) try { Files.writeString(Paths.get("data.csv"), stringBuilder); } catch (IOException e) {}
  if (!render) return;
  int view0 = CPU.CPU_Peek16(5);
  int view1 = CPU.CPU_Peek16(4);
  int view = physAddr(view0, view1);
  int obj0 = CPU.CPU_Peek16(3);
  int obj1 = CPU.CPU_Peek16(2);
  int obj = physAddr(obj0, obj1);
  stringBuilder.append(String.format("%04X:%04X,%04X:%04X,%04X:%04X",
      CPU.CPU_Peek16(1), CPU.CPU_Peek16(0), view0, view1, obj0, obj1));
  int x = Memory.mem_readd(obj + 0x59);
  int y = Memory.mem_readd(obj + 0x5D);
  int z = Memory.mem_readd(obj + 0x61);
  int a1 = Memory.mem_readw(obj + 0x2F);
  int a2 = Memory.mem_readw(obj + 0x31);
  int a3 = Memory.mem_readw(obj + 0x33);
  stringBuilder.append("," + x + "," + y + "," + z + "," + a1 + "," + a2 + "," + a3);
  // 0x7E 8 lights 24 ints, 0xDE 3x4 matrix 12 ints
  for (int i = 0; i < 36; i++) stringBuilder.append(',').append(Memory.mem_readd(view + 0x7E + i * 4));
  stringBuilder.append("\n");
}
```

Ta-da! The motion is captured. What is left is just to read it properly.

- X is slowly increasing as the object moves from left to right, and X is the same everywhere,
in all the engines that I know, X is right.
- Y is making sharp bursts as the object jumps, the system is Y-up.
- Z is always positive, slowly decreasing and then increasing again. The object comes closer
and then moves farther away, the system is left handed.

The three rotations can be applied to any axis, in any order, and in opposite directions, giving
hundreds of possible combinations. It can be narrowed down by finding the period of fast rotation in one
direction and aligning the code with and the captured video.

Scratch that. I lost time and failed to align the rotations, but then I just set a breakpoint, set the 90-degree
values for each of the angles, and watched which direction the object rotated. Done in 20 minutes.
And *probably* the movements are a bit random, so the images from the screen and the coordinates must
be captured in the same run.

A little tweaking of the focal length and colors, and look at this.

![DOSBox debugger](uploads/demo96_source.png)
![DOSBox debugger](uploads/demo96_replica.png)

So this is how we did hacking in the 90s. And if you hacked differently, please share
your wisdom in the comments below.

**Retrospective** maybe? The right and wrong assumptions that led to the result.
- Assuming that the code was organized into subroutines - right, backed by experience.
- Instrumenting the code to capture call addresses and counts - right.
- The DOSBox dynamic core configuration issue - unexpected, solved correctly.
- Logging interrupts - wrong, the rendering was performed in the main execution flow.
- Trying to match interrupts - wrong, for the same reason.

The best way to deal with interrupts would probably have been to stop logging everything from the moment
an interrupt was entered until the first IRET instruction.

- Building the call tree - partially wrong. It contained connections that didn't actually exist.
However, the rendering part used conventional calls and was reconstructed correctly, which pointed
in the right direction for the next steps.
- Finding the dot product subroutine - the best insight. It gave a confirmed address of the illumination code.
- Searching for the vertex loop responsible for rotation - very wrong. The rotation was in plain sight
from the very beginning, in `0237:7741`.

But I rejected it because the processing was conditional on the `VectorObject[04]` list of boolean flags.
Some vertices were skipped (performance hack?), and I assumed that rotation must affect all vertices - wrong.

Another assumption was that vertex rotation must happen before illumination.
Wrong again: in the demo, the order was the opposite.

Then I started looking for rotation after rendering. That was an overshot. It was in the rendering routine.

- Dropping the search and returning to the ground facts - right.
- Disabling the rendering subroutine to see its impact - right.

And after discovering the documented data structures at the correct entry points,
there was hardly any challenge left.

It took awfully long. Writing down every little step took hours, instead of quickly trying things out
in five minutes, discarding the mistakes, and moving on. Hope it was worth it.

Thanks for reading.
