using System.Buffers;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace EvTrace.Data;

public sealed class SqliteException(string message, int code) : Exception(message) { public int Code => code; }

/// <summary>
/// The small part of the SQLite C API that EvTrace needs. Windows 10 and later include SQLite as winsqlite3.dll,
/// so no third-party binary is shipped. It is loaded from System32 only, which prevents DLL planting.
/// </summary>
internal static unsafe partial class Native
{
    const string Lib = "evtrace-sqlite";
    public const int OK = 0, INTERRUPT = 9, ROW = 100, DONE = 101;

    static Native() => NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve);

    static nint Resolve(string name, Assembly asm, DllImportSearchPath? path)
    {
        if (name != Lib) return 0;
        if (OperatingSystem.IsWindows()) return NativeLibrary.Load("winsqlite3.dll", asm, DllImportSearchPath.System32);
        return NativeLibrary.Load("libsqlite3.so.0"); // used for running the test suite on Linux
    }

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] public static partial int sqlite3_open_v2(string file, out nint db, int flags, nint vfs);
    [LibraryImport(Lib)] public static partial int sqlite3_close_v2(nint db);
    [LibraryImport(Lib)] public static partial nint sqlite3_errmsg(nint db);
    [LibraryImport(Lib)] public static partial int sqlite3_busy_timeout(nint db, int ms);
    [LibraryImport(Lib)] public static partial void sqlite3_interrupt(nint db);
    [LibraryImport(Lib)] public static partial int sqlite3_prepare_v2(nint db, byte* sql, int len, out nint stmt, out byte* tail);
    [LibraryImport(Lib)] public static partial int sqlite3_step(nint stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_reset(nint stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_finalize(nint stmt);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_int64(nint stmt, int i, long v);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_null(nint stmt, int i);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_text(nint stmt, int i, byte* v, int len, nint free);
    [LibraryImport(Lib)] public static partial int sqlite3_bind_blob(nint stmt, int i, byte* v, int len, nint free);
    [LibraryImport(Lib)] public static partial int sqlite3_column_type(nint stmt, int i);
    [LibraryImport(Lib)] public static partial long sqlite3_column_int64(nint stmt, int i);
    [LibraryImport(Lib)] public static partial byte* sqlite3_column_text(nint stmt, int i);
    [LibraryImport(Lib)] public static partial byte* sqlite3_column_blob(nint stmt, int i);
    [LibraryImport(Lib)] public static partial int sqlite3_column_bytes(nint stmt, int i);
    [LibraryImport(Lib)] public static partial long sqlite3_last_insert_rowid(nint db);
    [LibraryImport(Lib)] public static partial int sqlite3_changes(nint db);
    [LibraryImport(Lib)] public static partial nint sqlite3_libversion();
}

/// <summary>One connection. Not for concurrent use; callers hold a lock.</summary>
internal sealed unsafe class Db : IDisposable
{
    nint _h;
    public static string Version => Marshal.PtrToStringUTF8(Native.sqlite3_libversion()) ?? "?";

    public Db(string path, bool readOnly = false)
    {
        const int ReadOnly = 1, ReadWrite = 2, Create = 4, FullMutex = 0x10000;
        int rc = Native.sqlite3_open_v2(path, out _h, (readOnly ? ReadOnly : ReadWrite | Create) | FullMutex, 0);
        if (rc != Native.OK)
        {
            var ex = new SqliteException($"Could not open the local index: {Message()}", rc);
            Native.sqlite3_close_v2(_h); _h = 0;
            throw ex;
        }
        Native.sqlite3_busy_timeout(_h, 5000);
    }

    string Message() => _h == 0 ? "out of memory" : Marshal.PtrToStringUTF8(Native.sqlite3_errmsg(_h)) ?? "unknown error";
    internal SqliteException Error(int rc) => new($"Local index error: {Message()}", rc);
    public long LastId => Native.sqlite3_last_insert_rowid(_h);
    public int Changes => Native.sqlite3_changes(_h);

    public Stmt Prepare(string sql)
    {
        ObjectDisposedException.ThrowIf(_h == 0, this);
        var bytes = Encoding.UTF8.GetBytes(sql);
        fixed (byte* p = bytes)
        {
            int rc = Native.sqlite3_prepare_v2(_h, p, bytes.Length, out nint s, out _);
            if (rc != Native.OK) throw Error(rc);
            return new Stmt(this, s);
        }
    }

    /// <summary>Runs one fixed statement with bound arguments.</summary>
    public void Exec(string sql, params object?[] args) { using var s = Prepare(sql); s.BindAll(args); while (s.Step()) { } }
    public long? Scalar(string sql, params object?[] args) { using var s = Prepare(sql); s.BindAll(args); return s.Step() && !s.IsNull(0) ? s.Long(0) : null; }

    /// <summary>Stops the running statement when the token is cancelled.</summary>
    public CancellationTokenRegistration InterruptOn(CancellationToken cancel) => cancel.Register(() => { var h = _h; if (h != 0) Native.sqlite3_interrupt(h); });

    public void Dispose() { if (_h != 0) { Native.sqlite3_close_v2(_h); _h = 0; } }
}

internal sealed unsafe class Stmt(Db db, nint h) : IDisposable
{
    static readonly nint Transient = -1;
    nint _h = h;

    void Check(int rc) { if (rc != Native.OK) throw db.Error(rc); }

    public Stmt Bind(int i, long v) { Check(Native.sqlite3_bind_int64(_h, i, v)); return this; }
    public Stmt Bind(int i, long? v) { Check(v is long x ? Native.sqlite3_bind_int64(_h, i, x) : Native.sqlite3_bind_null(_h, i)); return this; }
    public Stmt Bind(int i, string? v)
    {
        if (v is null) { Check(Native.sqlite3_bind_null(_h, i)); return this; }
        int max = Encoding.UTF8.GetMaxByteCount(v.Length);
        byte[]? rented = max > 1024 ? ArrayPool<byte>.Shared.Rent(max) : null;
        Span<byte> buf = rented ?? stackalloc byte[1024];
        try { int n = Encoding.UTF8.GetBytes(v, buf); fixed (byte* p = buf) Check(Native.sqlite3_bind_text(_h, i, p, n, Transient)); }
        finally { if (rented is not null) ArrayPool<byte>.Shared.Return(rented); }
        return this;
    }
    public Stmt Bind(int i, ReadOnlySpan<byte> v) { fixed (byte* p = v) Check(Native.sqlite3_bind_blob(_h, i, p, v.Length, Transient)); return this; }

    public void BindAll(IReadOnlyList<object?> args)
    {
        for (int i = 0; i < args.Count; i++)
            switch (args[i])
            {
                case null: Bind(i + 1, (string?)null); break;
                case string s: Bind(i + 1, s); break;
                case int n: Bind(i + 1, (long)n); break;
                case long n: Bind(i + 1, n); break;
                default: throw new ArgumentException("Unsupported SQL argument type.");
            }
    }

    public bool Step()
    {
        int rc = Native.sqlite3_step(_h);
        if (rc == Native.ROW) return true;
        if (rc == Native.DONE) return false;
        if (rc == Native.INTERRUPT) throw new OperationCanceledException();
        throw db.Error(rc);
    }

    public void Run() { try { while (Step()) { } } finally { Native.sqlite3_reset(_h); } }
    public void Reset() => Native.sqlite3_reset(_h);
    public bool IsNull(int i) => Native.sqlite3_column_type(_h, i) == 5;
    public long Long(int i) => Native.sqlite3_column_int64(_h, i);
    public long? LongOrNull(int i) => IsNull(i) ? null : Long(i);
    public ReadOnlySpan<byte> Utf8(int i) { var p = Native.sqlite3_column_text(_h, i); return p == null ? default : new(p, Native.sqlite3_column_bytes(_h, i)); }
    public ReadOnlySpan<byte> Blob(int i) { var p = Native.sqlite3_column_blob(_h, i); return p == null ? default : new(p, Native.sqlite3_column_bytes(_h, i)); }
    public string Text(int i) => Encoding.UTF8.GetString(Utf8(i));
    public void Dispose() { if (_h != 0) { Native.sqlite3_finalize(_h); _h = 0; } }
}
