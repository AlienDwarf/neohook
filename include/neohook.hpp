// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0
// NeoHook C++ wrapper for RAII and type safety.
#pragma once
#include "neohook.h"
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace neohook
{
    /**
     * @brief Resolves leading jump stubs/import thunks to the real code address.
     */
    inline void *code_from_pointer(const void *pointer)
    {
        return static_cast<void *>(detours_code_from_pointer(static_cast<const uint8_t *>(pointer)));
    }

    // ----------------- Module / PE introspection -----------------

    /** @brief A module loaded in the current process. */
    struct ModuleInfo
    {
        void *base = nullptr;
        uint32_t size = 0;
        std::string name;
    };

    /** @brief A single entry in a module's Export Address Table. */
    struct ExportInfo
    {
        uint32_t ordinal = 0;
        std::string name;      // empty for ordinal-only exports
        void *address = nullptr;
        std::string forwarder; // non-empty only for forwarded exports
    };

    /** @brief A single imported function in a module's import table. */
    struct ImportInfo
    {
        std::string dll;
        std::string name;                  // empty when imported by ordinal
        uint32_t ordinal = 0xFFFFFFFFu;    // 0xFFFFFFFF when imported by name
        void *address = nullptr;
    };

    namespace detail
    {
        inline std::string from_c(const char *s)
        {
            return s ? std::string(s) : std::string();
        }
    }

    /**
     * @brief Enumerates every module loaded in the calling process.
     */
    inline std::vector<ModuleInfo> enumerate_modules()
    {
        std::vector<ModuleInfo> out;
        void *h = detours_enumerate_modules();
        if (!h)
            return out;

        size_t n = detours_modules_len(h);
        out.reserve(n);
        for (size_t i = 0; i < n; ++i)
        {
            ModuleInfo m;
            m.base = detours_modules_base(h, i);
            m.size = detours_modules_size(h, i);
            m.name = detail::from_c(detours_modules_name(h, i));
            out.push_back(std::move(m));
        }
        detours_modules_free(h);
        return out;
    }

    /**
     * @brief Returns a module's entry point (the main executable's if @p h_module is null).
     */
    inline void *get_entry_point(void *h_module)
    {
        return static_cast<void *>(detours_get_entry_point(h_module));
    }

    /**
     * @brief Enumerates the exports (EAT) of a loaded module.
     */
    inline std::vector<ExportInfo> enumerate_exports(void *h_module)
    {
        std::vector<ExportInfo> out;
        void *h = detours_enumerate_exports(h_module);
        if (!h)
            return out;

        size_t n = detours_exports_len(h);
        out.reserve(n);
        for (size_t i = 0; i < n; ++i)
        {
            ExportInfo e;
            e.ordinal = detours_exports_ordinal(h, i);
            e.name = detail::from_c(detours_exports_name(h, i));
            e.address = const_cast<uint8_t *>(detours_exports_address(h, i));
            e.forwarder = detail::from_c(detours_exports_forwarder(h, i));
            out.push_back(std::move(e));
        }
        detours_exports_free(h);
        return out;
    }

    /**
     * @brief Enumerates the imports of a loaded module across all imported DLLs.
     */
    inline std::vector<ImportInfo> enumerate_imports(void *h_module)
    {
        std::vector<ImportInfo> out;
        void *h = detours_enumerate_imports(h_module);
        if (!h)
            return out;

        size_t n = detours_imports_len(h);
        out.reserve(n);
        for (size_t i = 0; i < n; ++i)
        {
            ImportInfo im;
            im.dll = detail::from_c(detours_imports_dll(h, i));
            im.name = detail::from_c(detours_imports_name(h, i));
            im.ordinal = detours_imports_ordinal(h, i);
            im.address = const_cast<uint8_t *>(detours_imports_address(h, i));
            out.push_back(std::move(im));
        }
        detours_imports_free(h);
        return out;
    }

    /**
     * @brief Resolves an exported function by name, loading the module if needed.
     */
    inline void *find_function(const std::string &module, const std::string &func)
    {
        return const_cast<uint8_t *>(detours_find_function(module.c_str(), func.c_str()));
    }

    /**
     * @brief Resolves an exported function by ordinal, loading the module if needed.
     */
    inline void *find_function(const std::string &module, uint16_t ordinal)
    {
        return const_cast<uint8_t *>(detours_find_function_by_ordinal(module.c_str(), ordinal));
    }

    /**
     * @brief Resolves a symbol inside a module via dbghelp, covering PDB symbols
     *        as well as exports - so non-exported functions can be found by name.
     *
     * Returns nullptr if dbghelp cannot initialize, the module is not loaded, or
     * the symbol is unknown.
     */
    inline void *resolve_symbol(const std::string &module, const std::string &symbol)
    {
        return const_cast<uint8_t *>(detours_resolve_symbol(module.c_str(), symbol.c_str()));
    }

    // ----------------- Signature inference -----------------

    /**
     * @brief Infers the argument count and types, return type and calling
     *        convention of a function from its machine code.
     *
     * A best-effort estimate: see DetoursSignature for what is reported.
     * Returns std::nullopt if @p func is null or its code is not readable.
     */
    inline std::optional<DetoursSignature> infer_signature(const void *func)
    {
        DetoursSignature sig{};
        if (!detours_infer_signature(static_cast<const uint8_t *>(func), &sig))
            return std::nullopt;
        return sig;
    }

    /**
     * @brief Like infer_signature(const void *), for the export @p func of
     *        @p module (loaded if needed).
     */
    inline std::optional<DetoursSignature> infer_signature(const std::string &module, const std::string &func)
    {
        DetoursSignature sig{};
        if (!detours_infer_signature_by_name(module.c_str(), func.c_str(), &sig))
            return std::nullopt;
        return sig;
    }

    // ----------------- Pattern / signature scanning -----------------

    /**
     * @brief Resolves an IDA / x64dbg-style byte signature inside a module.
     *
     * @param h_module Base address (HMODULE) of the module to scan.
     * @param pattern  Signature string, e.g. "48 8B 05 ?? ?? ?? ?? E8".
     * @return The address of the first match in the module's executable
     *         regions, or nullptr if it does not match.
     */
    inline void *scan_module(void *h_module, const std::string &pattern)
    {
        return const_cast<uint8_t *>(detours_scan_module(h_module, pattern.c_str()));
    }

    /**
     * @brief Resolves a signature inside a module identified by name, loading it
     *        if necessary.
     */
    inline void *scan_module(const std::string &module, const std::string &pattern)
    {
        return const_cast<uint8_t *>(detours_scan_module_by_name(module.c_str(), pattern.c_str()));
    }

    /**
     * @brief Resolves a signature within @p len bytes starting at @p start,
     *        limited to committed, readable regions.
     */
    inline void *scan_range(const void *start, size_t len, const std::string &pattern)
    {
        return const_cast<uint8_t *>(detours_scan_range(
            static_cast<const uint8_t *>(start), static_cast<uintptr_t>(len), pattern.c_str()));
    }

    /**
     * @brief Resolves the absolute target of a near branch (call/jmp/jcc rel)
     *        at @p addr by decoding the instruction. Returns null if @p addr is
     *        not a near-branch instruction.
     */
    inline void *resolve_call_target(const void *addr)
    {
        return const_cast<uint8_t *>(
            detours_resolve_call_target(static_cast<const uint8_t *>(addr)));
    }

    /**
     * @brief Resolves the absolute address referenced by a RIP-relative memory
     *        operand at @p addr. Returns null if there is no such operand.
     */
    inline void *resolve_rip_relative(const void *addr)
    {
        return const_cast<uint8_t *>(
            detours_resolve_rip_relative(static_cast<const uint8_t *>(addr)));
    }

    /**
     * @brief Resolves a relative reference from its raw encoding:
     *        addr + instr_len + *(int32_t*)(addr + disp_offset).
     */
    inline void *resolve_relative(const void *addr, size_t disp_offset, size_t instr_len)
    {
        return const_cast<uint8_t *>(detours_resolve_relative(
            static_cast<const uint8_t *>(addr),
            static_cast<uintptr_t>(disp_offset),
            static_cast<uintptr_t>(instr_len)));
    }

    // ----------------- Hook detection -----------------

    /**
     * @brief Checks whether the function at @p func is hooked: an inline jump,
     *        a breakpoint, other changed bytes, or a hardware breakpoint.
     *
     * @return The hook found, or std::nullopt if the function matches its
     *         module's file.
     * @throws std::runtime_error if @p func is not inside a loaded module or the
     *         module's file cannot be read.
     */
    inline std::optional<DetoursDetectedHook> check_function(const void *func)
    {
        DetoursDetectedHook hook{};
        switch (detours_check_function(static_cast<const uint8_t *>(func), &hook)) {
        case 1: return hook;
        case 0: return std::nullopt;
        default: throw std::runtime_error("NeoHook: Failed to check the function");
        }
    }

    /**
     * @brief Checks whether the export @p func of @p module (loaded if needed)
     *        is hooked, inline or in the export table.
     * @throws std::runtime_error if the export cannot be found or the module's
     *         file cannot be read.
     */
    inline std::optional<DetoursDetectedHook> check_export(const std::string &module, const std::string &func)
    {
        DetoursDetectedHook hook{};
        switch (detours_check_export(module.c_str(), func.c_str(), &hook)) {
        case 1: return hook;
        case 0: return std::nullopt;
        default: throw std::runtime_error("NeoHook: Failed to check the export");
        }
    }

    /**
     * @brief Scans a loaded module for hooks: its exported functions, its export
     *        table and its import table.
     * @throws std::runtime_error if the module is not loaded or its file cannot
     *         be read.
     */
    inline std::vector<DetoursDetectedHook> scan_module_hooks(const std::string &module)
    {
        void *handle = detours_scan_module_hooks(module.c_str());
        if (!handle)
            throw std::runtime_error("NeoHook: Failed to scan the module for hooks");
        std::vector<DetoursDetectedHook> hooks(detours_detected_hooks_len(handle));
        for (size_t i = 0; i < hooks.size(); ++i)
            detours_detected_hooks_get(handle, i, &hooks[i]);
        detours_detected_hooks_free(handle);
        return hooks;
    }

    // ----------------- Control Flow Guard (CFG) awareness -----------------

    namespace cfg
    {
        /**
         * @brief Returns whether NeoHook will register CFG call targets for this
         *        process (its CFG mitigation policy, or an override).
         */
        inline bool is_enforced()
        {
            return detours_cfg_is_enforced() != 0;
        }

        /**
         * @brief Overrides CFG handling. Pass -1 for auto-detection, 0 to force
         *        it off (no-op), or 1 to force it on.
         */
        inline void set_enforcement(int mode)
        {
            detours_cfg_set_enforcement(mode);
        }

        /**
         * @brief Marks @p entry as a valid CFG indirect-call target so
         *        runtime-generated code is callable through a guarded call.
         *        Returns true if it was registered.
         */
        inline bool register_valid_target(const void *entry)
        {
            return detours_cfg_register_valid_target(static_cast<const uint8_t *>(entry)) != 0;
        }
    } // namespace cfg

    /**
     * @brief Releases executable stubs retired by earlier unhooks, once no thread
     *        is executing inside them.
     *
     * Done automatically at the start of every transaction; call it directly from
     * code that only ever unhooks and never installs again.
     */
    inline void reclaim()
    {
        detours_reclaim();
    }

    /**
     * @brief Manages the lifetime of installed hooks.
     *
     * When this object is destroyed, all hooks referenced by the underlying
     * handle are removed automatically.
     */
    class HookGuard
    {
        friend class Transaction;

    public:
        explicit HookGuard(void *handle) : handle_(handle) {}

        ~HookGuard()
        {
            if (handle_)
            {
                detours_handle_unhook_and_free(handle_);
            }
        }

        // No copying
        HookGuard(const HookGuard &) = delete;
        HookGuard &operator=(const HookGuard &) = delete;

        // Move support
        HookGuard(HookGuard &&other) noexcept : handle_(other.handle_)
        {
            other.handle_ = nullptr;
        }

        HookGuard &operator=(HookGuard &&other) noexcept
        {
            if (this != &other)
            {
                if (handle_)
                {
                    detours_handle_unhook_and_free(handle_);
                }

                handle_ = other.handle_;
                other.handle_ = nullptr;
            }
            return *this;
        }

        /**
         * @brief Returns the number of hook slots in this guard.
         *
         * Transaction::detach() empties a slot without shrinking the guard, so
         * indices stay stable; an emptied slot behaves like an out-of-range index.
         */
        size_t count() const
        {
            return handle_ ? static_cast<size_t>(detours_handle_len(handle_)) : 0;
        }

        /**
         * @brief Returns the original function pointer for the hook at @p index.
         *
         * For inline hooks, this is the trampoline entry.
         * For IAT hooks, this is the original imported function pointer.
         */
        template <typename T>
        T get_original_ptr(size_t index) const
        {
            return reinterpret_cast<T>(const_cast<uint8_t *>(detours_handle_get_original_ptr(handle_, index)));
        }

        /**
         * @brief Disables the hook at @p index without unhooking it.
         *
         * Restores the original code/pointer while keeping the hook installed so
         * it can be re-enabled later. Returns true on success.
         */
        bool disable(size_t index)
        {
            return handle_ && detours_handle_set_enabled(handle_, index, 0) != 0;
        }

        /**
         * @brief Re-enables a previously disabled hook at @p index.
         *
         * Returns true on success.
         */
        bool enable(size_t index)
        {
            return handle_ && detours_handle_set_enabled(handle_, index, 1) != 0;
        }

        /**
         * @brief Returns whether the hook at @p index is currently enabled.
         */
        bool is_enabled(size_t index) const
        {
            return handle_ && detours_handle_is_enabled(handle_, index) != 0;
        }

    private:
        void *handle_ = nullptr;
    };

    /**
     * @brief High-level transaction wrapper.
     */
    class Transaction
    {
    public:
        Transaction()
        {
            tx_ = detours_transaction_begin();
            if (!tx_)
                throw std::runtime_error("NeoHook: Failed to begin transaction");
        }

        ~Transaction()
        {
            if (tx_)
            {
                // If the transaction is still active, abort it to clean up any queued hooks.
                detours_transaction_abort(tx_);
            }
        }

        Transaction(const Transaction &) = delete;
        Transaction &operator=(const Transaction &) = delete;

        Transaction(Transaction &&) = delete;
        Transaction &operator=(Transaction &&) = delete;

        /**
         * @brief Chooses whether the commit suspends the other threads of the
         * process while it patches code. It does by default.
         *
         * Pass false only when nothing else can run the code being patched.
         */
        void suspend_threads(bool suspend)
        {
            if (!tx_ || !detours_transaction_suspend_threads(tx_, suspend ? 1 : 0))
            {
                throw std::runtime_error("NeoHook: Failed to set thread suspension");
            }
        }

        /**
         * @brief Selects every other thread of the process, which is the default.
         */
        void update_all_threads()
        {
            if (!tx_ || !detours_transaction_update_all_threads(tx_))
            {
                throw std::runtime_error("NeoHook: Failed to update all threads");
            }
        }

        /**
         * @brief Adds the thread identified by @p thread_id to the threads the
         * commit suspends, and limits the commit to the threads added this way.
         *
         * Note: this expects a Win32 thread ID, not a HANDLE.
         */
        void update_thread(uint32_t thread_id)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            if (!detours_transaction_update_thread(tx_, thread_id))
                throw std::runtime_error("NeoHook: Failed to update thread");
        }

        /**
         * @brief Queues an inline hook.
         *
         * @return The original function pointer cast to type T.
         */
        template <typename T>
        T attach(void *target, T detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            auto *tramp = detours_transaction_attach(
                tx_,
                static_cast<uint8_t *>(target),
                reinterpret_cast<const uint8_t *>(detour));

            if (!tramp)
                throw std::runtime_error("NeoHook: Failed to attach hook");

            return reinterpret_cast<T>(tramp);
        }

        /**
         * @brief Queues a redirect-only inline hook without a trampoline.
         *
         * For detours that never call the original: get_original_ptr()
         * returns null for this hook.
         */
        void attach_patch(void *target, const void *detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            if (!detours_transaction_attach_patch(tx_, static_cast<uint8_t *>(target),
                                                  static_cast<const uint8_t *>(detour)))
            {
                throw std::runtime_error("NeoHook: Failed to attach patch hook");
            }
        }

        /**
         * @brief Queues an inline hook in the padding before @p target.
         *
         * Writes the jump to @p detour into the int3 / nop padding in front of
         * the function and a two-byte jump at its entry.
         *
         * @return The original function pointer cast to type T.
         */
        template <typename T>
        T attach_hotpatch(void *target, T detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            auto *tramp = detours_transaction_attach_hotpatch(
                tx_,
                static_cast<uint8_t *>(target),
                reinterpret_cast<const uint8_t *>(detour));

            if (!tramp)
                throw std::runtime_error("NeoHook: Failed to attach hot-patch hook");

            return reinterpret_cast<T>(tramp);
        }

        /**
         * @brief Queues one hook from an existing HookGuard to be removed on commit.
         *
         * The other hooks in @p guard keep their indices; the removed slot stays
         * empty and cannot be detached again. @p guard must stay alive and must
         * not be moved-assigned until this transaction is committed or aborted.
         */
        void detach(HookGuard &guard, size_t index)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            if (!guard.handle_ || !detours_transaction_detach(tx_, guard.handle_, static_cast<uintptr_t>(index)))
                throw std::runtime_error("NeoHook: Failed to detach hook");
        }

        /**
         * @brief Queues an IAT (Import Address Table) hook.
         */
        void attach_iat(void *h_module, const std::string &dll, const std::string &func, const void *detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction invalid");

            if (!detours_transaction_attach_iat(tx_, h_module, dll.c_str(), func.c_str(),
                                                static_cast<const uint8_t *>(detour)))
            {
                throw std::runtime_error("NeoHook: Failed to attach IAT hook");
            }
        }

        /**
         * @brief Queues an EAT (Export Address Table) hook.
         *
         * Redirects the named export of @p h_module for every consumer that
         * resolves it after commit (e.g. via GetProcAddress).
         */
        void attach_eat(void *h_module, const std::string &func, const void *detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction invalid");

            if (!detours_transaction_attach_eat(tx_, h_module, func.c_str(),
                                                static_cast<const uint8_t *>(detour)))
            {
                throw std::runtime_error("NeoHook: Failed to attach EAT hook");
            }
        }

        /**
         * @brief Resolves a byte signature inside a module and queues an inline
         *        hook on the matched address.
         *
         * The signature-based counterpart to attach(): the target is located by
         * scanning @p module's executable regions for @p pattern (IDA / x64dbg
         * syntax, e.g. "48 8B 05 ?? ?? ?? ?? E8"). The module is loaded if it is
         * not already present.
         *
         * @return The original function pointer (trampoline) cast to type T.
         */
        template <typename T>
        T attach_pattern(const std::string &module, const std::string &pattern, T detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            auto *tramp = detours_transaction_attach_pattern(
                tx_,
                module.c_str(),
                pattern.c_str(),
                reinterpret_cast<const uint8_t *>(detour));

            if (!tramp)
                throw std::runtime_error("NeoHook: Failed to attach pattern hook");

            return reinterpret_cast<T>(tramp);
        }

        /**
         * @brief Resolves an exported function by name and queues an inline hook
         *        on it.
         *
         * Convenience counterpart to attach() for named exports: loads @p module
         * if needed, resolves @p func, and queues an inline hook on the function
         * body, intercepting every caller in the process.
         *
         * @return The original function pointer (trampoline) cast to type T.
         */
        template <typename T>
        T attach_export(const std::string &module, const std::string &func, T detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            auto *tramp = detours_transaction_attach_export(
                tx_,
                module.c_str(),
                func.c_str(),
                reinterpret_cast<const uint8_t *>(detour));

            if (!tramp)
                throw std::runtime_error("NeoHook: Failed to attach export hook");

            return reinterpret_cast<T>(tramp);
        }

        /**
         * @brief Queues a VTable hook for the given slot index.
         *
         * @return The original function pointer cast to type T.
         */
        template <typename T>
        T attach_vtable(void **vtable, size_t index, T detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction invalid");

            auto *original = detours_transaction_attach_vtable(
                tx_,
                reinterpret_cast<uint8_t **>(vtable),
                static_cast<uintptr_t>(index),
                reinterpret_cast<const uint8_t *>(detour));

            if (!original)
                throw std::runtime_error("NeoHook: Failed to attach VTable hook");

            return reinterpret_cast<T>(original);
        }

        /**
         * @brief Queues a per-instance VTable hook for the given slot index.
         *
         * The object's VTable is cloned so only that instance is affected.
         *
         * @return The original function pointer cast to type T.
         */
        template <typename T>
        T attach_vtable_instance(void **object_vptr, size_t index, size_t vtable_len, T detour)
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction invalid");

            auto *original = detours_transaction_attach_vtable_instance(
                tx_,
                reinterpret_cast<uint8_t **>(object_vptr),
                static_cast<uintptr_t>(index),
                static_cast<uintptr_t>(vtable_len),
                reinterpret_cast<const uint8_t *>(detour));

            if (!original)
                throw std::runtime_error("NeoHook: Failed to attach per-instance VTable hook");

            return reinterpret_cast<T>(original);
        }

        /**
         * @brief Atomically applies all queued hooks.
         *
         * @return A HookGuard that restores the original state when destroyed.
         */
        HookGuard commit()
        {
            if (!tx_)
                throw std::runtime_error("NeoHook: Transaction is no longer valid");

            // The commit consumes the transaction whether it succeeds or not.
            void *handle = detours_transaction_commit(tx_);
            tx_ = nullptr;
            if (!handle)
                throw std::runtime_error("NeoHook: Transaction commit failed");

            return HookGuard(handle);
        }

        void abort()
        {
            if (tx_)
            {
                detours_transaction_abort(tx_);
                tx_ = nullptr;
            }
        }

    private:
        DetourTransaction *tx_ = nullptr;
    };

    /**
     * @brief RAII guard for a VEH (hardware-breakpoint) hook.
     *
     * Redirects @p target to @p detour using a CPU hardware breakpoint and a
     * vectored exception handler, without modifying the target's bytes. The
     * breakpoint is cleared on every thread when the guard is destroyed.
     *
     * At most four VEH hooks can be active at once (one per debug register).
     */
    class VehHook
    {
    public:
        VehHook(const void *target, const void *detour)
        {
            hook_ = detours_veh_install(
                static_cast<const uint8_t *>(target),
                static_cast<const uint8_t *>(detour));
            if (!hook_)
                throw std::runtime_error("NeoHook: Failed to install VEH hook");
        }

        /**
         * @brief Installs a VEH hook that also builds a callable gateway to the
         *        original function, retrievable with original().
         *
         * Lets the detour forward to the original - e.g. to use its return value -
         * without re-triggering the breakpoint.
         */
        static VehHook with_original(const void *target, const void *detour)
        {
            ::VehHook *h = detours_veh_install_with_original(
                static_cast<const uint8_t *>(target),
                static_cast<const uint8_t *>(detour));
            if (!h)
                throw std::runtime_error("NeoHook: Failed to install VEH hook with original");
            return VehHook(h);
        }

        /**
         * @brief Returns the callable original-function pointer, cast to T.
         *
         * Null unless the hook was created with with_original().
         */
        template <typename T>
        T original() const
        {
            return reinterpret_cast<T>(const_cast<uint8_t *>(detours_veh_original(hook_)));
        }

        ~VehHook()
        {
            if (hook_)
                detours_veh_unhook(hook_);
        }

        VehHook(const VehHook &) = delete;
        VehHook &operator=(const VehHook &) = delete;

        VehHook(VehHook &&other) noexcept : hook_(other.hook_)
        {
            other.hook_ = nullptr;
        }

        VehHook &operator=(VehHook &&other) noexcept
        {
            if (this != &other)
            {
                if (hook_)
                    detours_veh_unhook(hook_);
                hook_ = other.hook_;
                other.hook_ = nullptr;
            }
            return *this;
        }

        /// Removes the hook early. Idempotent.
        void unhook()
        {
            if (hook_)
            {
                detours_veh_unhook(hook_);
                hook_ = nullptr;
            }
        }

    private:
        explicit VehHook(::VehHook *hook) : hook_(hook) {}

        ::VehHook *hook_ = nullptr;
    };

    /**
     * @brief RAII guard for a mid-function / arbitrary-address detour.
     *
     * Redirects @p target - which may be any instruction boundary, not just a
     * function entry - to a context @p handler. The handler receives a pointer
     * to a ::HookContext snapshot of the general-purpose registers, flags, XMM
     * registers and MXCSR, which it may read or modify before the original
     * instructions resume.
     *
     * The original bytes are restored when the guard is destroyed.
     */
    class MidHook
    {
    public:
        MidHook(const void *target, MidHookHandler handler)
        {
            hook_ = detours_midhook_install(
                static_cast<const uint8_t *>(target), handler);
            if (!hook_)
                throw std::runtime_error("NeoHook: Failed to install mid-function hook");
        }

        ~MidHook()
        {
            if (hook_)
                detours_midhook_unhook(hook_);
        }

        MidHook(const MidHook &) = delete;
        MidHook &operator=(const MidHook &) = delete;

        MidHook(MidHook &&other) noexcept : hook_(other.hook_)
        {
            other.hook_ = nullptr;
        }

        MidHook &operator=(MidHook &&other) noexcept
        {
            if (this != &other)
            {
                if (hook_)
                    detours_midhook_unhook(hook_);
                hook_ = other.hook_;
                other.hook_ = nullptr;
            }
            return *this;
        }

        /// Removes the hook early, restoring the original bytes. Idempotent.
        void unhook()
        {
            if (hook_)
            {
                detours_midhook_unhook(hook_);
                hook_ = nullptr;
            }
        }

    private:
        ::MidHook *hook_ = nullptr;
    };

    /**
     * @brief RAII guard for an INT3 (software-breakpoint) hook.
     *
     * Redirects @p target to @p detour by patching a single 0xCC byte at the
     * target entry and routing the resulting breakpoint through a vectored
     * exception handler. Unlike VehHook there is no four-hook limit, and threads
     * created after the install still trap. The original byte is restored when
     * the guard is destroyed.
     *
     * Like VehHook, the detour fully replaces the target; there is no trampoline
     * to call the original through.
     */
    class Int3Hook
    {
    public:
        Int3Hook(const void *target, const void *detour)
        {
            hook_ = detours_int3_install(
                static_cast<const uint8_t *>(target),
                static_cast<const uint8_t *>(detour));
            if (!hook_)
                throw std::runtime_error("NeoHook: Failed to install INT3 hook");
        }

        /**
         * @brief Installs an INT3 hook that also builds a callable gateway to the
         *        original function, retrievable with original().
         *
         * Lets the detour forward to the original without re-triggering the
         * breakpoint.
         */
        static Int3Hook with_original(const void *target, const void *detour)
        {
            ::Int3Hook *h = detours_int3_install_with_original(
                static_cast<const uint8_t *>(target),
                static_cast<const uint8_t *>(detour));
            if (!h)
                throw std::runtime_error("NeoHook: Failed to install INT3 hook with original");
            return Int3Hook(h);
        }

        /**
         * @brief Returns the callable original-function pointer, cast to T.
         *
         * Null unless the hook was created with with_original().
         */
        template <typename T>
        T original() const
        {
            return reinterpret_cast<T>(const_cast<uint8_t *>(detours_int3_original(hook_)));
        }

        ~Int3Hook()
        {
            if (hook_)
                detours_int3_unhook(hook_);
        }

        Int3Hook(const Int3Hook &) = delete;
        Int3Hook &operator=(const Int3Hook &) = delete;

        Int3Hook(Int3Hook &&other) noexcept : hook_(other.hook_)
        {
            other.hook_ = nullptr;
        }

        Int3Hook &operator=(Int3Hook &&other) noexcept
        {
            if (this != &other)
            {
                if (hook_)
                    detours_int3_unhook(hook_);
                hook_ = other.hook_;
                other.hook_ = nullptr;
            }
            return *this;
        }

        /// Removes the hook early, restoring the original byte. Idempotent.
        void unhook()
        {
            if (hook_)
            {
                detours_int3_unhook(hook_);
                hook_ = nullptr;
            }
        }

    private:
        explicit Int3Hook(::Int3Hook *hook) : hook_(hook) {}

        ::Int3Hook *hook_ = nullptr;
    };

    /**
     * @brief RAII guard for a delay / on-load hook.
     *
     * Registers @p detour for @p module ! @p func and installs it automatically
     * when @p module is loaded (or immediately, if it is already present).
     * NeoHook inline-hooks ntdll!LdrLoadDll once to detect the load. The detour
     * fully replaces the target (no trampoline). The request is removed - and the
     * original byte restored if it was installed - when the guard is destroyed.
     */
    class DelayHook
    {
    public:
        DelayHook(const std::string &module, const std::string &func, const void *detour)
        {
            hook_ = detours_delay_register(
                module.c_str(), func.c_str(), static_cast<const uint8_t *>(detour));
            if (!hook_)
                throw std::runtime_error("NeoHook: Failed to register delay hook");
        }

        ~DelayHook()
        {
            if (hook_)
                detours_delay_unhook(hook_);
        }

        DelayHook(const DelayHook &) = delete;
        DelayHook &operator=(const DelayHook &) = delete;

        DelayHook(DelayHook &&other) noexcept : hook_(other.hook_)
        {
            other.hook_ = nullptr;
        }

        DelayHook &operator=(DelayHook &&other) noexcept
        {
            if (this != &other)
            {
                if (hook_)
                    detours_delay_unhook(hook_);
                hook_ = other.hook_;
                other.hook_ = nullptr;
            }
            return *this;
        }

        /// True once the module has been loaded and the hook is installed.
        bool is_active() const
        {
            return hook_ && detours_delay_is_active(hook_) != 0;
        }

        /// Removes the request early, restoring the original byte if installed.
        void unhook()
        {
            if (hook_)
            {
                detours_delay_unhook(hook_);
                hook_ = nullptr;
            }
        }

    private:
        ::DelayHook *hook_ = nullptr;
    };

    /**
     * @brief RAII guard for the anti-tamper watchdog.
     *
     * Spawns a background thread that wakes every @p interval_ms, compares each
     * guarded region against the snapshot taken by guard(), and - depending on
     * set_detect_only() - either rewrites the region or only reports it through
     * the on_tamper() callback. The thread is stopped and joined on destruction.
     *
     * Install the hook *before* guarding its bytes: guard() snapshots what is
     * there at that moment, and that image is what the watchdog restores. Call
     * unguard() before unhooking the target.
     */
    class Watchdog
    {
    public:
        /** @brief Signature of the tamper callback. Runs on the watchdog thread. */
        typedef DetoursTamperCallback TamperCallback;

        explicit Watchdog(uint32_t interval_ms)
        {
            wd_ = detours_watchdog_create(interval_ms);
            if (!wd_)
                throw std::runtime_error("NeoHook: Failed to create watchdog");
        }

        ~Watchdog()
        {
            if (wd_)
                detours_watchdog_destroy(wd_);
        }

        Watchdog(const Watchdog &) = delete;
        Watchdog &operator=(const Watchdog &) = delete;

        Watchdog(Watchdog &&other) noexcept : wd_(other.wd_)
        {
            other.wd_ = nullptr;
        }

        Watchdog &operator=(Watchdog &&other) noexcept
        {
            if (this != &other)
            {
                if (wd_)
                    detours_watchdog_destroy(wd_);
                wd_ = other.wd_;
                other.wd_ = nullptr;
            }
            return *this;
        }

        /**
         * @brief Snapshots @p len bytes at @p target and starts guarding them.
         *
         * @return A non-zero guard id for unguard(), or 0 on failure.
         */
        uint64_t guard(const void *target, size_t len)
        {
            return wd_ ? detours_watchdog_guard(wd_, static_cast<const uint8_t *>(target),
                                                static_cast<uintptr_t>(len))
                       : 0;
        }

        /** @brief Stops guarding the region identified by @p id. */
        bool unguard(uint64_t id)
        {
            return wd_ && detours_watchdog_unguard(wd_, id) != 0;
        }

        /** @brief How many times a tampered region has been rewritten so far. */
        uint64_t restorations() const
        {
            return wd_ ? detours_watchdog_restorations(wd_) : 0;
        }

        /**
         * @brief Selects the reaction to tampering: re-apply the patch (false,
         *        the default) or only report it (true).
         */
        bool set_detect_only(bool detect_only)
        {
            return wd_ && detours_watchdog_set_mode(wd_, detect_only ? 1 : 0) != 0;
        }

        /**
         * @brief Installs the tamper callback, invoked once per tamper episode.
         *
         * @p user is passed back unchanged on every invocation and must outlive
         * the watchdog.
         */
        bool on_tamper(TamperCallback cb, void *user = nullptr)
        {
            return wd_ && detours_watchdog_set_on_tamper(wd_, cb, user) != 0;
        }

        /** @brief Clears a previously installed tamper callback. */
        bool clear_on_tamper()
        {
            return wd_ && detours_watchdog_set_on_tamper(wd_, nullptr, nullptr) != 0;
        }

        /** @brief Stops the background thread early. Idempotent. */
        void destroy()
        {
            if (wd_)
            {
                detours_watchdog_destroy(wd_);
                wd_ = nullptr;
            }
        }

    private:
        ::Watchdog *wd_ = nullptr;
    };
}
