// P/Invoke declarations for crates/ffi/include/p99.h (SPEC §11). Keep in
// sync with the header. Strings are NUL-terminated UTF-8.

using System.Runtime.InteropServices;

namespace NinetyNine.VaultKit;

[StructLayout(LayoutKind.Sequential)]
public struct P99Buf
{
    public IntPtr Ptr;
    public nuint Len;
}

public enum P99Status : uint
{
    Ok = 0, CardRemoved = 1, Card = 2, NotFound = 3, Capacity = 4, MgmtKey = 5, Decrypt = 6,
    NoVault = 7, Format = 8, Unsupported = 9, Invalid = 10, Rng = 11, Locked = 12,
    TouchTimeout = 13, WrongPin = 14, PinBlocked = 15, Panic = 255,
}

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
public delegate void P99TouchFn(IntPtr ctx);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
public delegate void P99RemovalFn(IntPtr ctx, IntPtr readerId);

internal static unsafe class Native
{
    const string Lib = "p99_ffi";
    const CallingConvention CC = CallingConvention.Cdecl;

    [DllImport(Lib, CallingConvention = CC)] public static extern void p99_buf_free(P99Buf buf);
    [DllImport(Lib, CallingConvention = CC)] public static extern void p99_last_error(out P99Buf buf);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_list_cards(out P99Buf json);

    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_open([MarshalAs(UnmanagedType.LPUTF8Str)] string reader, out IntPtr session);
    [DllImport(Lib, CallingConvention = CC)] public static extern void p99_close(IntPtr s);

    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_provision([MarshalAs(UnmanagedType.LPUTF8Str)] string reader, byte* pass, nuint passLen,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? label, out IntPtr session);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_provision_with_bank_mode([MarshalAs(UnmanagedType.LPUTF8Str)] string reader, byte* pass, nuint passLen,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? label, [MarshalAs(UnmanagedType.U1)] bool singleBank, out IntPtr session);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_provision_with_options([MarshalAs(UnmanagedType.LPUTF8Str)] string reader, byte* pass, nuint passLen,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? label, [MarshalAs(UnmanagedType.U1)] bool singleBank, byte pinAttempts, out IntPtr session);

    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_unlock(IntPtr s, byte* pass, nuint passLen);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_pin_tries(IntPtr s, out uint left);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_pin_attempts(IntPtr s, out uint left, out uint limit);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_reset_piv(IntPtr s, uint expectedSerial);
    [DllImport(Lib, CallingConvention = CC)] public static extern void p99_lock(IntPtr s);
    [DllImport(Lib, CallingConvention = CC)][return: MarshalAs(UnmanagedType.U1)] public static extern bool p99_is_unlocked(IntPtr s);
    [DllImport(Lib, CallingConvention = CC)] public static extern void p99_set_touch_callback(IntPtr s, P99TouchFn? fn, IntPtr ctx);
    [DllImport(Lib, CallingConvention = CC)] public static extern void p99_set_removal_callback(IntPtr s, P99RemovalFn? fn, IntPtr ctx);

    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_list_entries(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string? host, out P99Buf json);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_reveal_field(IntPtr s, ulong id, uint field, out P99Buf value);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_totp_now(IntPtr s, ulong id, ulong unixTime, out P99Buf code, out uint secondsLeft);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_upsert_entry(IntPtr s, byte* json, nuint len, out ulong id);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_delete_entry(IntPtr s, ulong id);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_capacity(IntPtr s, out P99Buf json);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_set_single_bank(IntPtr s, [MarshalAs(UnmanagedType.U1)] bool singleBank);

    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_known_keys(IntPtr s, out P99Buf json);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_clone_to(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string reader, [MarshalAs(UnmanagedType.LPUTF8Str)] string? label);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_clone_to_with_pin_attempts(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string reader,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? label, byte pinAttempts);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_sync_with(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string reader, out uint relation);

    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_export_backup(IntPtr s, [MarshalAs(UnmanagedType.U1)] bool withRecoveryKey, out P99Buf file, out P99Buf recovery);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_import_backup(IntPtr s, byte* file, nuint len, byte* pass, nuint passLen,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? recoveryKey, out uint count);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_export_plain(IntPtr s, uint format, out P99Buf data);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_import_plain(IntPtr s, byte* data, nuint len, out P99Buf json);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_import_bitwarden(IntPtr s, byte* data, nuint len, byte* password, nuint passwordLen, out P99Buf json);

    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_gen_password(uint length, uint classFlags, out P99Buf pw);
    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_gen_passphrase(uint words, byte separator, out P99Buf pw);

    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_favicon_name(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string host, out P99Buf hex);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_favicon_seal(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string host, byte* png, nuint len, out P99Buf blob);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_favicon_open(IntPtr s, [MarshalAs(UnmanagedType.LPUTF8Str)] string host, byte* blob, nuint len, out P99Buf png);

    [DllImport(Lib, CallingConvention = CC)] public static extern P99Status p99_mock_enable(uint cards, uint flags, uint touchMs);
    [DllImport(Lib, CallingConvention = CC)]
    public static extern P99Status p99_mock_set_present([MarshalAs(UnmanagedType.LPUTF8Str)] string reader, [MarshalAs(UnmanagedType.U1)] bool present);
}
