# 00 — A Web Dev's Guide to Reading This Codebase

> Read time: ~20 minutes. Prerequisite: you've written JavaScript / TypeScript / Node before.

This doc isn't about networking yet. It's the **bridge** between your web-dev brain and the C++/Linux codebase you're staring at. If you read 01–03 and felt like you needed crazy domain knowledge, that gap was probably less about networking and more about *how to even read this code*.

By the end of this doc, when you see something like `std::unique_ptr<flowsentinel::capture::PacketCapture>`, you should be able to mentally translate it back to something like `const capture = new PacketCapture()` and know that the daemon will free its memory automatically when the variable goes out of scope.

## The 60-second mental model

Everything in this project follows the same shape:

1. **A `.hpp` file** declares *what something is* — like a TypeScript `.d.ts` file or the `export` part of an ES module.
2. **A `.cpp` file** implements *how it does the thing* — the function bodies.
3. **Code is grouped into `namespace`s** — like ES module paths. `namespace flowsentinel::core` is the same idea as `import { Config } from 'flowsentinel/core'`.
4. **Classes hold state and behaviour** — pretty close to JS classes, with a few extra knobs.
5. **Memory is managed by you** — but we use tools (`unique_ptr`, RAII) that make it feel almost automatic.

That's it. Now let's expand each piece.

## Why files come in pairs

In JavaScript:

```js
// users.js — declaration AND implementation in one file
export function getUser(id) {
  return db.users.find(id);
}
```

In C++:

```cpp
// include/users.hpp — declaration only
namespace users {
    User get_user(int id);
}

// src/users.cpp — implementation
#include "users.hpp"
namespace users {
    User get_user(int id) {
        return db_users_find(id);
    }
}
```

**Why split?** Two reasons:

1. **Compile times.** Anyone who wants to *call* `get_user()` only needs `users.hpp` — they don't need to recompile when you change the implementation in `users.cpp`. JS doesn't have this problem because it's interpreted.
2. **Inlining.** If a function is short, the C++ compiler can paste its body into the caller's machine code (no function-call overhead). That requires the body to be in the header. You'll see `inline bool parse_ipv4(...)` in `decoder/ip_header.hpp` for exactly this reason — it's a hot-path function that has to be as fast as possible.

When you see a function declared in `.hpp` and *not* implemented inline in the header, look in the corresponding `.cpp` file (same path, same name).

## `namespace` is just JS modules with different syntax

```js
// In JS
import { Config } from 'flowsentinel/core/config';
const cfg = new Config();
```

```cpp
// In C++
#include "flowsentinel/core/config_manager.hpp"
flowsentinel::core::Config cfg;
```

The `::` is the same idea as `.` in `Math.PI`. It's a path separator into nested namespaces.

You'll see `using` declarations at the top of files:

```cpp
using flowsentinel::core::Config;
using flowsentinel::core::load_config;
```

That's like JS:

```js
import { Config, load_config } from 'flowsentinel/core';
```

After the `using` line, you can write `Config` instead of the full `flowsentinel::core::Config` for the rest of the file.

## Classes — close to JS, with some extra knobs

```js
// JS
class Counter {
  constructor(start = 0) {
    this.value = start;
  }
  increment() {
    this.value++;
  }
}
```

```cpp
// C++
class Counter {
  public:
    Counter(int start = 0) : value_(start) {}
    void increment() { value_++; }
  private:
    int value_;
};
```

Differences worth knowing:

- **`public:` / `private:`** — visibility markers. Everything after `public:` is callable from outside; everything after `private:` is internal. In JS, `#` prefix or convention is used; here it's explicit sections. **Class members default to `private`.** That's the only difference between `class` and `struct` — `struct` defaults to `public`. Both are the same kind of thing otherwise.

- **`Counter(int start = 0) : value_(start) {}`** — the colon-separated list before the `{}` is the **member initializer list**. It's how you set member variables before the constructor body runs. Roughly: `this.value_ = start` happens here, not in the body.

- **Trailing underscore on `value_`** — convention to distinguish member variables from local variables or arguments. Like `_private` in JS.

- **`void`** — the return type "this function returns nothing." JS has no equivalent; in TS you'd write `: void`.

## References (`&`) and pointers (`*`) — the C++ equivalent of "object references"

In JavaScript:

```js
const obj = { x: 1 };
function modify(o) { o.x = 99; }
modify(obj);
console.log(obj.x); // 99 — JS passes objects by reference
```

C++ defaults to **passing by value** (copies). To get JS-like reference behaviour, you use `&`:

```cpp
struct Point { int x; };
void modify(Point& p) { p.x = 99; }  // & = pass by reference
Point pt{1};
modify(pt);
// pt.x is now 99
```

**`const Point& p`** is "a reference, and the function promises not to modify it." Very common in our codebase — it's how we pass big objects efficiently without copying and without giving the function permission to change them.

Pointers (`*`) are similar but more dangerous — they can be `nullptr` (the equivalent of `null`), and you have to dereference them explicitly with `*p` or `p->field`. JS has no equivalent because every JS object is effectively always a pointer. Most modern C++ uses references and smart pointers; raw `*` is mainly for interop with C libraries like libpcap.

In our code:

```cpp
// PacketHandler::on_packet takes a reference to a const Timestamp
// and a raw pointer to const bytes (because libpcap gives us a raw pointer)
virtual void on_packet(const core::Timestamp& ts,
                       const std::uint8_t* data,
                       std::size_t cap_len) noexcept = 0;
```

Translation: "I'm getting a timestamp by reference (no copy), and a buffer of bytes via a raw pointer that I promise not to modify."

## `unique_ptr` — automatic memory cleanup

In JS, when no one is referencing an object any more, the garbage collector frees it. Eventually. Maybe.

In C++, you tell the compiler *when* to free things. The modern way is `std::unique_ptr<T>`:

```cpp
{
    std::unique_ptr<PacketCapture> capture =
        PacketCapture::open_live(cfg, handler);
    // Use `capture` like a normal pointer: capture->run();
    // ...
}  // <-- when we exit this scope, capture is automatically destroyed
   //     and its destructor (pcap_close) is called. No leak.
```

It's like JS GC but **deterministic** — you know exactly when cleanup happens (when the variable leaves scope).

The `unique_ptr` is **unique**: it can't be copied. It can only be *moved* (transferred). This makes ownership unambiguous. If you have a `unique_ptr` to a `PacketCapture`, *you* own it; no one else does.

Read `main.cpp` and look for `std::unique_ptr<...>`. Notice how those objects clean themselves up without an explicit `delete` anywhere. That's RAII (next section).

## RAII — the most important C++ idea you've never heard of

**R**esource **A**cquisition **I**s **I**nitialization. Means: tie a resource (memory, file handle, lock, network socket) to an object's lifetime. When the object is created, acquire the resource. When the object is destroyed, release it.

In JS you'd write:

```js
const file = await fs.open('foo');
try {
  await doStuff(file);
} finally {
  await file.close();  // manual cleanup
}
```

In C++ with RAII:

```cpp
class File {
public:
    File(const std::string& path) { fd_ = ::open(path.c_str(), O_RDONLY); }
    ~File() { ::close(fd_); }   // destructor — runs automatically
private:
    int fd_;
};

void do_stuff() {
    File f("foo");
    // ... use f ...
}   // <-- f goes out of scope here; ~File() runs; fd is closed
    //     No try/finally needed. No way to forget.
```

The destructor (`~File()`) runs *guaranteed*, even if an exception is thrown.

**FlowSentinel uses RAII heavily.** Examples:

- `PacketCapture` owns a `pcap_t*`. Its destructor calls `pcap_close()`. You can't leak a pcap handle.
- `unique_ptr<T>` owns a heap-allocated T. Its destructor calls `delete`. You can't leak the object.

Read `src/capture/packet_capture.cpp` and look at the destructor (`~PacketCapture`). One line: `pcap_close(handle_)`. That's the entire cleanup story.

## `virtual` — polymorphism, like extending a class in JS

In JS:

```js
class Handler { onEvent(e) { throw new Error('not implemented'); } }
class Logger extends Handler { onEvent(e) { console.log(e); } }
```

In C++:

```cpp
class Handler {
public:
    virtual void on_event(const Event& e) noexcept = 0;
    virtual ~Handler() = default;
};
class Logger : public Handler {
public:
    void on_event(const Event& e) noexcept override {
        std::cout << e;
    }
};
```

- **`virtual`** = "subclasses may override this." JS methods are virtual by default; C++ requires you to mark them.
- **`= 0`** at the end of a declaration = "pure virtual" / abstract. The class can't be instantiated until a subclass provides a body. Like an abstract method.
- **`override`** = "I'm intentionally overriding the base method." Lets the compiler catch typos (if the signature doesn't match anything, it errors).

Our `PacketHandler` (in `include/flowsentinel/capture/packet_capture.hpp`) is a pure virtual interface with one method. The `DetectingHandler` in `main.cpp` inherits from it and provides the body. Same pattern, same idea as JS.

## Templates — like TypeScript generics, but more powerful

```ts
// TS
function first<T>(arr: T[]): T { return arr[0]; }
```

```cpp
// C++
template <typename T>
T first(const std::vector<T>& arr) { return arr[0]; }
```

Where it shows up in our code:

- `std::vector<int>` — a growable array of ints. Like `int[]` in TS.
- `std::array<int, 10>` — a fixed-size array of 10 ints, size known at compile time. No TS equivalent.
- `std::unordered_map<KeyType, ValueType>` — a hash map. Like `Map<KeyType, ValueType>` in JS.
- `std::optional<T>` — a value of type T or "nothing." Like `T | undefined` in TS (but as of C++11 only, we'll replace it with bool + out param).
- `std::unique_ptr<T>` — already explained.

When you see `<` in C++ code in a *type position*, it's a template parameter, not a less-than comparison. `std::array<std::uint32_t, 32>` reads as "an array of 32-bit unsigned ints, length 32."

## `constexpr` and the standard library prefix

- **`std::`** = "from the standard library." Like importing from Node's built-in modules.
- **`constexpr`** = "this value is known at compile time and can be computed before the program runs." Faster than a runtime variable, and the compiler can use it to make decisions about generated code. No JS equivalent — JS evaluates everything at runtime.

You'll see `constexpr std::size_t kEthernetHeaderLen = 14;` in `protocol_decoder.cpp`. That's a *named constant* that the compiler bakes in. We use them everywhere — magic numbers like "14" are forbidden by code review; they get names.

## Bitwise operators — same as JS

You've probably written `a & b` or `a | b` rarely in JS. In systems programming they're everywhere because protocol headers pack multiple fields into single bytes.

Same operators, same meaning:

- `a & b` — bitwise AND (both bits 1 → 1).
- `a | b` — bitwise OR (either bit 1 → 1).
- `a << n` — left shift (multiply by 2ⁿ).
- `a >> n` — right shift (divide by 2ⁿ).
- `~a` — bitwise NOT (flip every bit).

Example from our codebase:

```cpp
// types.hpp:
namespace TcpFlag {
    constexpr std::uint8_t kSyn = 0x02;   // = 0b00000010
    constexpr std::uint8_t kAck = 0x10;   // = 0b00010000
}

// Check if SYN is set and ACK is not:
if ((pi.tcp_flags & (TcpFlag::kSyn | TcpFlag::kAck)) == TcpFlag::kSyn) { ... }
```

Step-by-step:
- `kSyn | kAck` = `0b00010010` (a mask covering both bits)
- `pi.tcp_flags & mask` zeroes out all bits we don't care about
- Comparing the result to `kSyn` = `0b00000010` confirms exactly "SYN yes, ACK no"

Same operators as JS; just used more often.

## `enum class` — like TS enums, but type-safe

```cpp
enum class Protocol : std::uint8_t {
    kUnknown = 0,
    kIcmp = 1,
    kTcp = 6,
    kUdp = 17,
    kSctp = 132,
};
```

- The `: std::uint8_t` means the enum is stored as a byte.
- You refer to values as `Protocol::kIcmp`, not just `kIcmp`. Type-safe — you can't accidentally compare a `Protocol` value to a `Color` value.

Like TypeScript's `enum`, but you can't accidentally mix them up with raw integers.

## Just enough Linux to read the codebase

You're going to encounter these terms:

- **`/etc/...`, `/var/log/...`** — Linux's file system convention. Config goes in `/etc`, logs in `/var/log`. We use this convention but most of our files are in `~/Desktop/flowsentinel/`.
- **Process** — a running program with its own memory. Each invocation of `./flowsentinel` is one process.
- **Thread** — a unit of execution *inside* a process. A process can have many threads sharing the same memory. JS is single-threaded by default; the daemon is also (for now) but will eventually have multiple threads.
- **File descriptor (fd)** — an integer the kernel uses to identify "an open thing" (a file, a network socket, a device). The first three are stdin (0), stdout (1), stderr (2). Sockets are higher numbers.
- **Syscall** — a function the kernel exposes to userspace. `open()`, `read()`, `write()`, `socket()` are all syscalls. They're how programs interact with the OS.
- **Capability** — a permission bit. Linux historically had "root or not root" but newer versions split root's powers into ~40 capabilities. `CAP_NET_RAW` = can open raw network sockets. We need this to capture packets. The Docker container has it; the `dev` user inside doesn't inherit it automatically, which is why we have to `sudo`.

## How to read a C++ function definition

Take this example (one we have in our code):

```cpp
inline bool parse_ipv4(const std::uint8_t* data,
                       std::size_t available,
                       IpHeaderView& out) noexcept {
```

Read it like this:

1. **`inline`** — paste this function into the caller's code instead of calling it (optimization).
2. **`bool`** — returns true or false.
3. **`parse_ipv4`** — the function name.
4. **`const std::uint8_t* data`** — first arg: a pointer to constant unsigned 8-bit values. "Here's a byte buffer; don't modify it."
5. **`std::size_t available`** — second arg: how many bytes the buffer has. `std::size_t` is an unsigned integer big enough to count things.
6. **`IpHeaderView& out`** — third arg: a reference to an IpHeaderView struct that I'll *fill in*. This is the "output parameter" pattern.
7. **`noexcept`** — "I promise not to throw exceptions." Important for hot-path code (DD-008).
8. **`{` ... `}`** — the function body.

Equivalent TypeScript:

```ts
function parse_ipv4(
    data: Readonly<Uint8Array>,
    available: number,
    out: IpHeaderView,
): boolean {
    // ...
}
```

Once you can do this translation in your head reliably, the rest of the codebase opens up.

## What to do next

1. Re-read this doc. Then go back to **01** with these mental translations ready.
2. When you hit `std::unique_ptr<X>`, mentally read it as "a thing that owns an X and cleans it up."
3. When you hit `namespace foo::bar`, read it as `foo.bar` module.
4. When you hit `virtual void on_packet(...) = 0`, read it as "abstract method named `on_packet`."
5. When you hit `const X&` in a parameter, read it as "an X passed by reference, won't be modified."

If a specific code reference in 01-03 still doesn't make sense after that, **tell me which one** — that's a signal I should add an explanation right there.

## Cheat sheet

| C++ | JS / TS analogue | What it does |
|---|---|---|
| `namespace foo::bar` | module path `foo/bar` | scopes names |
| `class X { ... };` | `class X { ... }` | class definition (note semicolon!) |
| `struct X { ... };` | data-class-ish | same as class but public default |
| `X x;` | `const x = new X()` | creates X on the stack |
| `auto x = makeX();` | `const x = makeX()` | infer type from the right side |
| `const X& x` | `const x: Readonly<X>` (passed by ref) | read-only reference param |
| `X* p` | nullable pointer (rare in modern JS) | raw pointer (may be null) |
| `std::unique_ptr<X>` | smart object reference | auto-destroys when out of scope |
| `virtual void f() = 0` | abstract method | must be implemented by subclass |
| `override` | (none) | signals "I'm overriding base" |
| `template <typename T>` | generic `<T>` | type parameter |
| `std::optional<T>` | `T \| undefined` | maybe-a-T (C++17, we'll replace) |
| `constexpr int K = 10;` | constant known at build time | compile-time value |
| `noexcept` | (none) | "this function won't throw" |
| `~X()` | (none — GC does it) | destructor |

Print this. Keep it next to you. Within a week the translations become automatic.

You're now equipped to come back to 01, 02, 03. Start there.
