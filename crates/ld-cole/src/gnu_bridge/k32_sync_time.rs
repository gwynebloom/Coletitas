pub unsafe fn resolve_gnu_coledll_symbol(name: &[u8]) -> usize {
    unsafe {
        if name.is_empty() {
            return 0;
        }

        let crt_sym = lookup_cole_crt_symbol(name);
        if crt_sym != 0 {
            return crt_sym;
        }

        match name {
            b"DeleteCriticalSection" | b"RtlDeleteCriticalSection" => {
                return fn_addr(gnu_k32_delete_critical_section as *const ())
            }
            b"EnterCriticalSection" | b"RtlEnterCriticalSection" => {
                return fn_addr(gnu_k32_enter_critical_section as *const ())
            }
            b"LeaveCriticalSection" | b"RtlLeaveCriticalSection" => {
                return fn_addr(gnu_k32_leave_critical_section as *const ())
            }
            b"InitializeCriticalSection" | b"RtlInitializeCriticalSection" => {
                return fn_addr(gnu_k32_initialize_critical_section as *const ())
            }
            b"FreeLibrary" => return fn_addr(FreeLibrary as *const ()),
            b"GetLastError" | b"RtlGetLastWin32Error" => {
                return fn_addr(gnu_k32_get_last_error as *const ())
            }
            b"SetLastError" | b"RtlSetLastWin32Error" => {
                return fn_addr(gnu_k32_set_last_error as *const ())
            }
            b"GetModuleHandleA" => return fn_addr(GetModuleHandleA as *const ()),
            b"GetProcAddress" => return fn_addr(GetProcAddress as *const ()),
            b"LoadLibraryA" => return fn_addr(LoadLibraryA as *const ()),
            b"LoadLibraryW" => return fn_addr(LoadLibraryW as *const ()),
            b"LoadLibraryExW" => return fn_addr(LoadLibraryExW as *const ()),
            b"LoadLibraryExA" => return fn_addr(LoadLibraryExA as *const ()),
            b"GetModuleHandleW" => return fn_addr(GetModuleHandleW as *const ()),
            b"GetModuleHandleExW" => return fn_addr(GetModuleHandleExW as *const ()),
            b"GetModuleHandleExA" => return fn_addr(GetModuleHandleExA as *const ()),
            b"GetModuleFileNameW" => return fn_addr(GetModuleFileNameW as *const ()),
            b"GetModuleFileNameA" => return fn_addr(GetModuleFileNameA as *const ()),
            b"Sleep" => return fn_addr(gnu_k32_sleep as *const ()),
            b"TlsAlloc" => return fn_addr(gnu_k32_tls_alloc as *const ()),
            b"TlsGetValue" => return fn_addr(gnu_k32_tls_get_value as *const ()),
            b"TlsSetValue" => return fn_addr(gnu_k32_tls_set_value as *const ()),
            b"TlsFree" => return fn_addr(gnu_k32_tls_free as *const ()),
            b"VirtualProtect" => return fn_addr(gnu_k32_virtual_protect as *const ()),
            b"VirtualQuery" => return fn_addr(gnu_k32_virtual_query as *const ()),
            b"GetProcessHeap" => return fn_addr(gnu_k32_get_process_heap as *const ()),
            b"HeapCreate" => return fn_addr(gnu_k32_heap_create as *const ()),
            b"HeapDestroy" => return fn_addr(gnu_k32_heap_destroy as *const ()),
            b"HeapLock" => return fn_addr(gnu_k32_heap_lock as *const ()),
            b"HeapUnlock" => return fn_addr(gnu_k32_heap_unlock as *const ()),
            b"HeapAlloc" => return fn_addr(gnu_k32_heap_alloc as *const ()),
            b"HeapFree" => return fn_addr(gnu_k32_heap_free as *const ()),
            b"HeapReAlloc" => return fn_addr(gnu_k32_heap_realloc as *const ()),
            b"HeapSize" => return fn_addr(gnu_k32_heap_size as *const ()),
            b"HeapSetInformation" => return fn_addr(gnu_k32_heap_set_information as *const ()),
            b"VirtualAlloc" => return fn_addr(gnu_k32_virtual_alloc as *const ()),
            b"VirtualFree" => return fn_addr(gnu_k32_virtual_free as *const ()),
            b"GlobalAlloc" => return fn_addr(gnu_k32_global_alloc as *const ()),
            b"GlobalFree" => return fn_addr(gnu_k32_global_free as *const ()),
            b"LocalFree" => return fn_addr(gnu_k32_local_free as *const ()),
            b"GetCurrentProcess" => return fn_addr(gnu_k32_get_current_process as *const ()),
            b"GetCurrentThread" => return fn_addr(gnu_k32_get_current_thread as *const ()),
            b"GetCurrentProcessId" => return fn_addr(gnu_k32_get_current_process_id as *const ()),
            b"GetCurrentThreadId" => return fn_addr(gnu_k32_get_current_thread_id as *const ()),
            b"GetTickCount" => return fn_addr(gnu_k32_get_tick_count as *const ()),
            b"GetTickCount64" => return fn_addr(gnu_k32_get_tick_count64 as *const ()),
            b"__p__environ" => return fn_addr(gnu_ucrt_p_environ as *const ()),
            b"_set_new_mode" => return fn_addr(gnu_ucrt_set_new_mode as *const ()),
            b"calloc" => return fn_addr(gnu_ucrt_calloc as *const ()),
            b"free" => return fn_addr(gnu_ucrt_free as *const ()),
            b"malloc" => return fn_addr(gnu_ucrt_malloc as *const ()),
            b"realloc" => return fn_addr(gnu_ucrt_realloc as *const ()),
            b"_configthreadlocale" => return fn_addr(gnu_ucrt_configthreadlocale as *const ()),
            b"__setusermatherr" => return fn_addr(gnu_ucrt_setusermatherr as *const ()),
            b"__C_specific_handler" => return fn_addr(gnu_ucrt_c_specific_handler as *const ()),
            b"memcpy" => return fn_addr(gnu_ucrt_memcpy as *const ()),
            b"memmove" => return fn_addr(gnu_ucrt_memmove as *const ()),
            b"memset" => return fn_addr(gnu_ucrt_memset as *const ()),
            b"memcmp" => return fn_addr(gnu_ucrt_memcmp as *const ()),
            b"_set_app_type" | b"__set_app_type" => {
                return fn_addr(gnu_ucrt_set_app_type as *const ())
            }
            b"__p___argc" => return fn_addr(gnu_ucrt_p_argc as *const ()),
            b"__p___argv" => return fn_addr(gnu_ucrt_p_argv as *const ()),
            b"_cexit" | b"_c_exit" => return fn_addr(gnu_ucrt_cexit as *const ()),
            b"_configure_narrow_argv" => {
                return fn_addr(gnu_ucrt_configure_narrow_argv as *const ())
            }
            b"_crt_atexit" | b"_onexit" | b"atexit" => {
                return fn_addr(gnu_ucrt_crt_atexit as *const ())
            }
            b"_initialize_onexit_table" => {
                return fn_addr(gnu_ucrt_initialize_onexit_table as *const ())
            }
            b"_register_onexit_function" => {
                return fn_addr(gnu_ucrt_register_onexit_function as *const ())
            }
            b"_execute_onexit_table" => {
                return fn_addr(gnu_ucrt_execute_onexit_table as *const ())
            }
            b"_exit" | b"_Exit" => return fn_addr(gnu_ucrt_quick_exit as *const ()),
            b"_initialize_narrow_environment" => {
                return fn_addr(gnu_ucrt_initialize_narrow_environment as *const ())
            }
            b"_initterm" => return fn_addr(gnu_ucrt_initterm as *const ()),
            b"_initterm_e" => return fn_addr(gnu_ucrt_initterm_e as *const ()),
            b"_set_invalid_parameter_handler" => {
                return fn_addr(gnu_ucrt_set_invalid_parameter_handler as *const ())
            }
            b"abort" => return fn_addr(gnu_ucrt_abort as *const ()),
            b"exit" | b"ExitProcess" => return fn_addr(gnu_ucrt_exit as *const ()),
            b"signal" => return fn_addr(gnu_ucrt_signal as *const ()),
            b"__acrt_iob_func" => {
                return fn_addr(gnu_ucrt_acrt_iob_func as *const ())
            }
            b"__iob_func" | b"__p__iob" => {
                return fn_addr(gnu_msvcrt_iob_func as *const ())
            }
            b"__p__commode" => return fn_addr(gnu_ucrt_p_commode as *const ()),
            b"__p__fmode" => return fn_addr(gnu_ucrt_p_fmode as *const ()),
            b"__stdio_common_vfprintf" => {
                return fn_addr(gnu_ucrt_stdio_common_vfprintf as *const ())
            }
            b"printf" => return fn_addr(gnu_ucrt_printf as *const ()),
            b"putchar" | b"putc" => return fn_addr(gnu_ucrt_putchar as *const ()),
            b"fflush" => return fn_addr(gnu_ucrt_fflush as *const ()),
            b"puts" => return fn_addr(gnu_ucrt_puts as *const ()),
            b"setvbuf" => return fn_addr(gnu_ucrt_setvbuf as *const ()),
            b"strlen" => return fn_addr(gnu_ucrt_strlen as *const ()),
            b"strcmp" => return fn_addr(gnu_ucrt_strcmp as *const ()),
            b"strncmp" => return fn_addr(gnu_ucrt_strncmp as *const ()),
            b"__register_frame_info" => return fn_addr(gnu_ucrt_register_frame_info as *const ()),
            b"__deregister_frame_info" => return fn_addr(gnu_ucrt_deregister_frame_info as *const ()),
            b"_fmode" => return CRT_FMODE.get() as usize,
            b"_commode" => return CRT_COMMODE.get() as usize,
            b"__p__acmdln" => return fn_addr(gnu_msvcrt_p_acmdln as *const ()),
            b"__p__wcmdln" => return fn_addr(gnu_msvcrt_p_wcmdln as *const ()),
            b"_iob" => {
                return gnu_msvcrt_iob_func() as usize;
            }
            b"__getmainargs" => return fn_addr(gnu_msvcrt_getmainargs as *const ()),
            b"__wgetmainargs" => return fn_addr(gnu_msvcrt_wgetmainargs as *const ()),
            b"_amsg_exit" => return fn_addr(gnu_msvcrt_amsg_exit as *const ()),
            b"_errno" => return fn_addr(gnu_msvcrt_errno as *const ()),
            b"?terminate@@YAXXZ" => return fn_addr(gnu_ucrt_abort as *const ()),
            b"??2@YAPEAX_K@Z" | b"??_U@YAPEAX_K@Z" => return fn_addr(gnu_msvcrt_op_new as *const ()),
            b"??3@YAXPEAX@Z" | b"??_V@YAXPEAX@Z" => return fn_addr(gnu_msvcrt_op_delete as *const ()),
            b"??3@YAXPEAX_K@Z" | b"??_V@YAXPEAX_K@Z" => return fn_addr(gnu_msvcrt_op_delete_sized as *const ()),
            b"??0exception@std@@QEAA@XZ" => return fn_addr(gnu_msvcrt_exception_ctor_default as *const ()),
            b"??0exception@std@@QEAA@AEBQEBD@Z" => return fn_addr(gnu_msvcrt_exception_ctor_cstr as *const ()),
            b"??0exception@std@@QEAA@AEBQEBDH@Z" => return fn_addr(gnu_msvcrt_exception_ctor_cstr_noalloc as *const ()),
            b"??0exception@std@@QEAA@AEBV01@@Z" => return fn_addr(gnu_msvcrt_exception_ctor_copy as *const ()),
            b"??1exception@std@@UEAA@XZ" => return fn_addr(gnu_msvcrt_exception_dtor as *const ()),
            b"?what@exception@std@@UEBAPEBDXZ" => return fn_addr(gnu_msvcrt_exception_what as *const ()),
            b"?_type_info_dtor_internal_method@type_info@@QEAAXXZ" => {
                return fn_addr(gnu_msvcrt_type_info_dtor as *const ())
            }
            b"?_Xlength_error@std@@YAXPEBD@Z"
            | b"?_Xout_of_range@std@@YAXPEBD@Z"
            | b"?_Xinvalid_argument@std@@YAXPEBD@Z"
            | b"?_Xruntime_error@std@@YAXPEBD@Z" => {
                return fn_addr(gnu_msvcp_xerror_cstr as *const ())
            }
            b"?_Xbad_alloc@std@@YAXXZ" => return fn_addr(gnu_msvcp_xbad_alloc as *const ()),
            b"?_Syserror_map@std@@YAPEBDH@Z" | b"?_Winerror_map@std@@YAPEBDH@Z" => {
                return fn_addr(gnu_msvcp_syserror_map as *const ())
            }
            b"_CxxThrowException" => return fn_addr(gnu_msvcrt_cxx_throw_exception as *const ()),
            b"__CxxFrameHandler3" | b"__CxxFrameHandler4" | b"__GSHandlerCheck_EH" => {
                return fn_addr(gnu_msvcrt_cxx_frame_handler3 as *const ())
            }
            b"__GSHandlerCheck" | b"__GSHandlerCheck_SEH" => {
                return fn_addr(gnu_ucrt_c_specific_handler as *const ())
            }
            b"_wcslwr_s" => return fn_addr(gnu_msvcrt_wcslwr_s as *const ()),
            b"_wcsupr_s" => return fn_addr(gnu_msvcrt_wcsupr_s as *const ()),
            b"_strlwr_s" => return fn_addr(gnu_msvcrt_strlwr_s as *const ()),
            b"_strupr_s" => return fn_addr(gnu_msvcrt_strupr_s as *const ()),
            b"_controlfp_s" => return fn_addr(gnu_msvcrt_controlfp_s as *const ()),
            b"_controlfp" => return fn_addr(gnu_msvcrt_controlfp as *const ()),
            b"_invalid_parameter_noinfo" => return fn_addr(gnu_msvcrt_invalid_parameter_noinfo as *const ()),
            b"_invalid_parameter_noinfo_noreturn" => {
                return fn_addr(gnu_msvcrt_invalid_parameter_noinfo_noreturn as *const ())
            }
            b"_invoke_watson" => return fn_addr(gnu_msvcrt_invoke_watson as *const ()),
            b"wcscpy_s" => return fn_addr(gnu_msvcrt_wcscpy_s as *const ()),
            b"wcsncpy_s" => return fn_addr(gnu_msvcrt_wcsncpy_s as *const ()),
            b"wcscat_s" => return fn_addr(gnu_msvcrt_wcscat_s as *const ()),
            b"wcsncat_s" => return fn_addr(gnu_msvcrt_wcsncat_s as *const ()),
            b"strcpy_s" => return fn_addr(gnu_msvcrt_strcpy_s as *const ()),
            b"strncpy_s" => return fn_addr(gnu_msvcrt_strncpy_s as *const ()),
            b"strcat_s" => return fn_addr(gnu_msvcrt_strcat_s as *const ()),
            b"strncat_s" => return fn_addr(gnu_msvcrt_strncat_s as *const ()),
            b"memcpy_s" => return fn_addr(gnu_msvcrt_memcpy_s as *const ()),
            b"memmove_s" => return fn_addr(gnu_msvcrt_memmove_s as *const ()),
            b"__CppXcptFilter" => return fn_addr(gnu_msvcrt_xcpt_filter as *const ()),
            b"_lock" => return fn_addr(gnu_msvcrt_lock as *const ()),
            b"_unlock" => return fn_addr(gnu_msvcrt_unlock as *const ()),
            b"__dllonexit" => return fn_addr(gnu_msvcrt_dllonexit as *const ()),
            b"__crt_debugger_hook" | b"_crt_debugger_hook" => {
                return fn_addr(gnu_msvcrt_crt_debugger_hook as *const ())
            }
            b"_ismbblead" => return fn_addr(gnu_msvcrt_ismbblead as *const ()),
            b"_wputenv" => return fn_addr(gnu_msvcrt_wputenv as *const ()),
            b"_putenv" => return fn_addr(gnu_msvcrt_putenv as *const ()),
            b"_wputenv_s" => return fn_addr(gnu_msvcrt_wputenv_s as *const ()),
            b"_putenv_s" => return fn_addr(gnu_msvcrt_putenv_s as *const ()),
            b"fopen_s" => return fn_addr(gnu_ucrt_fopen_s as *const ()),
            b"_wfopen_s" => return fn_addr(gnu_ucrt_wfopen_s as *const ()),
            b"tolower" => return fn_addr(gnu_ucrt_tolower as *const ()),
            b"toupper" => return fn_addr(gnu_ucrt_toupper as *const ()),
            b"atoi" | b"atol" => return fn_addr(gnu_ucrt_atoi as *const ()),
            b"_atoi64" | b"atoll" => return fn_addr(gnu_ucrt_atoi64 as *const ()),
            b"_wtoi64" => return fn_addr(gnu_msvcrt_wtoi64 as *const ()),
            b"_wcslwr" => return fn_addr(gnu_msvcrt_wcslwr as *const ()),
            b"_wcsupr" => return fn_addr(gnu_msvcrt_wcsupr as *const ()),
            b"_wcsicmp" => return fn_addr(gnu_msvcrt_wcsicmp as *const ()),
            b"_wcsnicmp" => return fn_addr(gnu_msvcrt_wcsnicmp as *const ()),
            b"_wtol" | b"_wtoi" => return fn_addr(gnu_msvcrt_wtol as *const ()),
            b"_ultoa" => return fn_addr(gnu_msvcrt_ultoa as *const ()),
            b"_vsnwprintf" => return fn_addr(gnu_msvcrt_vsnwprintf as *const ()),
            b"_tell" => return fn_addr(gnu_msvcrt_tell as *const ()),
            b"_setmode" => return fn_addr(gnu_msvcrt_setmode as *const ()),
            b"_open_osfhandle" => return fn_addr(gnu_msvcrt_open_osfhandle as *const ()),
            b"_get_osfhandle" => return fn_addr(gnu_msvcrt_get_osfhandle as *const ()),
            b"_getch" => return fn_addr(gnu_msvcrt_getch as *const ()),
            b"_wpopen" => return fn_addr(gnu_msvcrt_wpopen as *const ()),
            b"_XcptFilter" => return fn_addr(gnu_msvcrt_xcpt_filter as *const ()),
            b"_local_unwind" => return fn_addr(gnu_msvcrt_local_unwind as *const ()),
            b"RtlFindLeastSignificantBit" => {
                return fn_addr(gnu_rtl_find_least_significant_bit as *const ())
            }
            b"RtlNtStatusToDosError" => return fn_addr(gnu_rtl_nt_status_to_dos_error as *const ()),
            b"RtlDosToGlibcError" => return fn_addr(gnu_rtl_dos_to_glibc_error as *const ()),
            b"RtlDosPathNameToNtPathName_U" => {
                return fn_addr(gnu_rtl_dos_path_name_to_nt_path_name_u as *const ())
            }
            b"RtlNtPathNameToUnixPathName" => {
                return fn_addr(gnu_rtl_nt_path_to_unix as *const ())
            }
            b"RtlCaptureContext" => return fn_addr(gnu_rtl_capture_context as *const ()),
            b"RtlLookupFunctionEntry" => {
                return fn_addr(gnu_rtl_lookup_function_entry as *const ())
            }
            b"RtlVirtualUnwind" => return fn_addr(gnu_rtl_virtual_unwind as *const ()),
            b"ColeClose" | b"NtClose" => return fn_addr(ColeClose as *const ()),
            b"ColeQueryInformationProcess" | b"NtQueryInformationProcess" => {
                return fn_addr(ColeQueryInformationProcess as *const ())
            }
            b"ColeSetInformationProcess" | b"NtSetInformationProcess" => {
                return fn_addr(ColeSetInformationProcess as *const ())
            }
            b"ColeFsControlFile" | b"NtFsControlFile" => {
                return fn_addr(ColeFsControlFile as *const ())
            }
            b"RtlRestoreContext" => return fn_addr(gnu_rtl_restore_context as *const ()),
            b"GetHandleInformation" => return fn_addr(gnu_k32_get_handle_information as *const ()),
            b"GetTempPath2A" => return fn_addr(gnu_k32_get_temp_path_a as *const ()),
            b"DisableThreadLibraryCalls" => return fn_addr(gnu_k32_disable_thread_library_calls as *const ()),
            b"NtQueryInformationThread" | b"ZwQueryInformationThread" => {
                return fn_addr(gnu_ntdll_nt_query_information_thread as *const ())
            }
            b"FindResourceExW" => return fn_addr(crate::pe_loader::FindResourceExW as *const ()),
            b"FindResourceW" => return fn_addr(crate::pe_loader::FindResourceW as *const ()),
            b"FindResourceExA" => return fn_addr(crate::pe_loader::FindResourceExA as *const ()),
            b"FindResourceA" => return fn_addr(crate::pe_loader::FindResourceA as *const ()),
            b"SizeofResource" => return fn_addr(crate::pe_loader::SizeofResource as *const ()),
            b"LoadResource" => return fn_addr(crate::pe_loader::LoadResource as *const ()),
            b"LockResource" => return fn_addr(crate::pe_loader::LockResource as *const ()),
            b"FreeResource" => return fn_addr(crate::pe_loader::FreeResource as *const ()),
            b"EnumResourceNamesA" => return fn_addr(crate::pe_loader::EnumResourceNamesA as *const ()),
            b"EnumResourceNamesW" => return fn_addr(crate::pe_loader::EnumResourceNamesW as *const ()),
            b"ColeLdrLoadModule" | b"LdrLoadDll" => {
                return fn_addr(crate::ldr_api::ColeLdrLoadModule as *const ())
            }
            b"ColeLdrGetProcAddress" | b"LdrGetProcedureAddress" => {
                return fn_addr(crate::ldr_api::ColeLdrGetProcAddress as *const ())
            }
            b"ColeLdrGetModuleHandle" | b"LdrGetDllHandle" => {
                return fn_addr(crate::ldr_api::ColeLdrGetModuleHandle as *const ())
            }
            b"RtlDllShutdownInProgress" => return fn_addr(gnu_ntdll_rtl_dll_shutdown_in_progress as *const ()),
            b"NtDelayExecution" | b"ZwDelayExecution" => return fn_addr(gnu_ntdll_nt_delay_execution as *const ()),
            b"NtQueryTimerResolution" | b"ZwQueryTimerResolution" => {
                return fn_addr(gnu_ntdll_nt_query_timer_resolution as *const ())
            }
            b"NtSetTimerResolution" | b"ZwSetTimerResolution" => {
                return fn_addr(gnu_ntdll_nt_set_timer_resolution as *const ())
            }
            b"__wine_dbg_output" => return fn_addr(gnu_ntdll_wine_dbg_output as *const ()),
            b"AllocateLocallyUniqueId" => return fn_addr(gnu_advapi_allocate_locally_unique_id as *const ()),
            b"RegNotifyChangeKeyValue" => return fn_addr(gnu_advapi_reg_notify_change_key_value as *const ()),
            b"InitializeSecurityDescriptor" => return fn_addr(gnu_advapi_initialize_security_descriptor as *const ()),
            b"SetSecurityDescriptorDacl" => return fn_addr(gnu_advapi_set_security_descriptor_dacl as *const ()),
            b"SetSecurityDescriptorGroup" | b"SetSecurityDescriptorOwner" => {
                return fn_addr(gnu_advapi_set_security_descriptor_owner as *const ())
            }
            b"IsValidSecurityDescriptor" => return fn_addr(gnu_advapi_is_valid_security_descriptor as *const ()),
            b"GetModuleFileNameExW" | b"K32GetModuleFileNameExW" => {
                return fn_addr(gnu_psapi_get_module_file_name_ex_w as *const ())
            }
            b"GetModuleFileNameExA" | b"K32GetModuleFileNameExA" => {
                return fn_addr(gnu_psapi_get_module_file_name_ex_a as *const ())
            }
            b"GetModuleBaseNameW" | b"K32GetModuleBaseNameW" => {
                return fn_addr(gnu_psapi_get_module_base_name_w as *const ())
            }
            b"GetModuleBaseNameA" | b"K32GetModuleBaseNameA" => {
                return fn_addr(gnu_psapi_get_module_base_name_a as *const ())
            }
            b"WinVerifyTrust" | b"WinVerifyTrustEx" => {
                return fn_addr(gnu_wintrust_win_verify_trust as *const ())
            }
            b"CreateSemaphoreA" => return fn_addr(gnu_k32_create_semaphore_a as *const ()),
            b"DeviceIoControl" => return fn_addr(gnu_k32_device_io_control as *const ()),
            b"GetTempPathA" => return fn_addr(gnu_k32_get_temp_path_a as *const ()),
            b"GetTempFileNameA" => return fn_addr(gnu_k32_get_temp_file_name_a as *const ()),
            b"ProcessIdToSessionId" => return fn_addr(gnu_k32_process_id_to_session_id as *const ()),
            b"SetProcessAffinityMask" => return fn_addr(gnu_k32_set_process_affinity_mask as *const ()),
            b"SetThreadContext" => return fn_addr(gnu_k32_set_thread_context as *const ()),
            b"_beginthreadex" => return fn_addr(gnu_ucrt_beginthreadex as *const ()),
            b"_endthreadex" => return fn_addr(gnu_ucrt_endthreadex as *const ()),
            b"__intrinsic_setjmp" | b"_setjmp" => return fn_addr(gnu_ucrt_intrinsic_setjmp as *const ()),
            b"longjmp" => return fn_addr(gnu_ucrt_longjmp as *const ()),
            b"_aligned_malloc" => return fn_addr(gnu_ucrt_aligned_malloc as *const ()),
            b"_aligned_free" => return fn_addr(gnu_ucrt_aligned_free as *const ()),
            b"_lock_file" => return fn_addr(gnu_ucrt_lock_file as *const ()),
            b"_unlock_file" => return fn_addr(gnu_ucrt_unlock_file as *const ()),
            b"_fstat64" => return fn_addr(gnu_ucrt_fstat64 as *const ()),
            b"_fstat64i32" | b"_fstat" => return fn_addr(gnu_ucrt_fstat64i32 as *const ()),
            b"remove" | b"_unlink" | b"unlink" => return fn_addr(gnu_ucrt_remove as *const ()),
            b"getenv" => return fn_addr(gnu_ucrt_getenv as *const ()),
            b"___mb_cur_max_func" => return fn_addr(gnu_ucrt_mb_cur_max_func as *const ()),
            b"localeconv" => return fn_addr(gnu_ucrt_localeconv as *const ()),
            b"setlocale" => return fn_addr(gnu_ucrt_setlocale as *const ()),
            b"_fdopen" | b"fdopen" => return fn_addr(gnu_ucrt_fdopen as *const ()),
            b"fopen" => return fn_addr(gnu_ucrt_fopen as *const ()),
            b"_wfopen" => return fn_addr(gnu_ucrt_wfopen as *const ()),
            b"fclose" => return fn_addr(gnu_ucrt_fclose as *const ()),
            b"fread" => return fn_addr(gnu_ucrt_fread as *const ()),
            b"fwrite" => return fn_addr(gnu_ucrt_fwrite as *const ()),
            b"fputc" => return fn_addr(gnu_ucrt_fputc as *const ()),
            b"fputs" => return fn_addr(gnu_ucrt_fputs as *const ()),
            b"getc" | b"fgetc" => return fn_addr(gnu_ucrt_fgetc as *const ()),
            b"ungetc" => return fn_addr(gnu_ucrt_ungetc as *const ()),
            b"fputwc" | b"putwc" => return fn_addr(gnu_ucrt_fputwc as *const ()),
            b"getwc" | b"fgetwc" => return fn_addr(gnu_ucrt_fgetwc as *const ()),
            b"ungetwc" => return fn_addr(gnu_ucrt_ungetwc as *const ()),
            b"ftell" => return fn_addr(gnu_ucrt_ftell as *const ()),
            b"_ftelli64" | b"ftello64" => return fn_addr(gnu_ucrt_ftelli64 as *const ()),
            b"fseek" => return fn_addr(gnu_ucrt_fseek as *const ()),
            b"_fseeki64" | b"fseeko64" => return fn_addr(gnu_ucrt_fseeki64 as *const ()),
            b"_fileno" | b"fileno" => return fn_addr(gnu_ucrt_fileno as *const ()),
            b"_lseeki64" | b"lseek64" => return fn_addr(gnu_ucrt_lseeki64 as *const ()),
            b"_read" => return fn_addr(gnu_ucrt_read as *const ()),
            b"_write" => return fn_addr(gnu_ucrt_write as *const ()),
            b"fmaxf" => return fn_addr(gnu_ucrt_fmaxf as *const ()),
            b"fminf" => return fn_addr(gnu_ucrt_fminf as *const ()),
            b"powf" => return fn_addr(gnu_ucrt_powf as *const ()),
            b"cosf" => return fn_addr(gnu_ucrt_cosf as *const ()),
            b"sinf" => return fn_addr(gnu_ucrt_sinf as *const ()),
            b"sqrtf" => return fn_addr(gnu_ucrt_sqrtf as *const ()),
            b"memchr" => return fn_addr(gnu_ucrt_memchr as *const ()),
            b"strchr" => return fn_addr(gnu_ucrt_strchr as *const ()),
            b"strrchr" => return fn_addr(gnu_ucrt_strrchr as *const ()),
            b"strstr" => return fn_addr(gnu_ucrt_strstr as *const ()),
            b"_strdup" | b"strdup" => return fn_addr(gnu_ucrt_strdup as *const ()),
            b"strncpy" => return fn_addr(gnu_ucrt_strncpy as *const ()),
            b"strnlen" => return fn_addr(gnu_ucrt_strnlen as *const ()),
            b"strcoll" => return fn_addr(gnu_ucrt_strcmp as *const ()),
            b"strxfrm" => return fn_addr(gnu_ucrt_strxfrm as *const ()),
            b"strtoul" => return fn_addr(gnu_ucrt_strtoul as *const ()),
            b"strtoull" => return fn_addr(gnu_ucrt_strtoull as *const ()),
            b"strtol" => return fn_addr(gnu_ucrt_strtol as *const ()),
            b"strtoll" => return fn_addr(gnu_ucrt_strtoll as *const ()),
            b"wcslen" => return fn_addr(gnu_ucrt_wcslen as *const ()),
            b"wcsnlen" => return fn_addr(gnu_ucrt_wcsnlen as *const ()),
            b"wcscmp" | b"wcscoll" => return fn_addr(gnu_ucrt_wcscmp as *const ()),
            b"wcsncmp" => return fn_addr(gnu_ucrt_wcsncmp as *const ()),
            b"wcsxfrm" => return fn_addr(gnu_ucrt_wcsxfrm as *const ()),
            b"towlower" => return fn_addr(gnu_ucrt_towlower as *const ()),
            b"towupper" => return fn_addr(gnu_ucrt_towupper as *const ()),
            b"iswctype" => return fn_addr(gnu_ucrt_iswctype as *const ()),
            b"wctype" => return fn_addr(gnu_ucrt_wctype as *const ()),
            b"mbrtowc" => return fn_addr(gnu_ucrt_mbrtowc as *const ()),
            b"mbsrtowcs" => return fn_addr(gnu_ucrt_mbsrtowcs as *const ()),
            b"wcrtomb" => return fn_addr(gnu_ucrt_wcrtomb as *const ()),
            b"strftime" => return fn_addr(gnu_ucrt_strftime as *const ()),
            b"wcsftime" => return fn_addr(gnu_ucrt_wcsftime as *const ()),
            b"rand_s" => return fn_addr(gnu_ucrt_rand_s as *const ()),
            b"_assert" => return fn_addr(gnu_ucrt_assert as *const ()),
            b"strerror" => return fn_addr(gnu_ucrt_strerror as *const ()),
            b"_crt_at_quick_exit" | b"at_quick_exit" => return fn_addr(gnu_ucrt_crt_atexit as *const ()),
            b"quick_exit" => return fn_addr(gnu_ucrt_quick_exit as *const ()),
            b"_wcsdup" | b"wcsdup" => return fn_addr(gnu_ucrt_wcsdup as *const ()),
            b"wcscpy" => return fn_addr(gnu_ucrt_wcscpy as *const ()),
            b"wcsncpy" => return fn_addr(gnu_ucrt_wcsncpy as *const ()),
            b"wcscat" => return fn_addr(gnu_ucrt_wcscat as *const ()),
            b"wcsncat" => return fn_addr(gnu_ucrt_wcsncat as *const ()),
            b"wcschr" => return fn_addr(gnu_ucrt_wcschr as *const ()),
            b"wcsrchr" => return fn_addr(gnu_ucrt_wcsrchr as *const ()),
            b"wcsstr" => return fn_addr(gnu_ucrt_wcsstr as *const ()),
            b"wcspbrk" => return fn_addr(gnu_ucrt_wcspbrk as *const ()),
            b"wcsspn" => return fn_addr(gnu_ucrt_wcsspn as *const ()),
            b"wcscspn" => return fn_addr(gnu_ucrt_wcscspn as *const ()),
            b"wcstok" | b"_wcstok" => return fn_addr(gnu_ucrt_wcstok as *const ()),
            b"wcstok_s" => return fn_addr(gnu_ucrt_wcstok_s as *const ()),
            b"wmemcpy" => return fn_addr(gnu_ucrt_wmemcpy as *const ()),
            b"wmemmove" => return fn_addr(gnu_ucrt_wmemmove as *const ()),
            b"wmemset" => return fn_addr(gnu_ucrt_wmemset as *const ()),
            b"wmemcmp" => return fn_addr(gnu_ucrt_wmemcmp as *const ()),
            b"wmemchr" => return fn_addr(gnu_ucrt_wmemchr as *const ()),
            b"wcstol" => return fn_addr(gnu_ucrt_wcstol as *const ()),
            b"wcstoul" => return fn_addr(gnu_ucrt_wcstoul as *const ()),
            b"wcstoll" | b"_wcstoi64" => return fn_addr(gnu_ucrt_wcstoll as *const ()),
            b"wcstoull" | b"_wcstoui64" => return fn_addr(gnu_ucrt_wcstoull as *const ()),
            b"wcstod" | b"wcstold" => return fn_addr(gnu_ucrt_wcstod as *const ()),
            b"wcstof" => return fn_addr(gnu_ucrt_wcstof as *const ()),
            b"_wtof" => return fn_addr(gnu_ucrt_wtof as *const ()),
            b"mbstowcs" => return fn_addr(gnu_ucrt_mbstowcs as *const ()),
            b"mbstowcs_s" => return fn_addr(gnu_ucrt_mbstowcs_s as *const ()),
            b"wcstombs" => return fn_addr(gnu_ucrt_wcstombs as *const ()),
            b"wcstombs_s" => return fn_addr(gnu_ucrt_wcstombs_s as *const ()),
            b"mbtowc" => return fn_addr(gnu_ucrt_mbtowc as *const ()),
            b"wctomb" => return fn_addr(gnu_ucrt_wctomb as *const ()),
            b"wctomb_s" => return fn_addr(gnu_ucrt_wctomb_s as *const ()),
            b"mblen" => return fn_addr(gnu_ucrt_mblen as *const ()),
            b"btowc" => return fn_addr(gnu_ucrt_btowc as *const ()),
            b"wctob" => return fn_addr(gnu_ucrt_wctob as *const ()),
            b"wcsrtombs" => return fn_addr(gnu_ucrt_wcsrtombs as *const ()),
            b"iswalpha" => return fn_addr(gnu_ucrt_iswalpha as *const ()),
            b"iswdigit" => return fn_addr(gnu_ucrt_iswdigit as *const ()),
            b"iswalnum" => return fn_addr(gnu_ucrt_iswalnum as *const ()),
            b"iswspace" => return fn_addr(gnu_ucrt_iswspace as *const ()),
            b"iswupper" => return fn_addr(gnu_ucrt_iswupper as *const ()),
            b"iswlower" => return fn_addr(gnu_ucrt_iswlower as *const ()),
            b"iswxdigit" => return fn_addr(gnu_ucrt_iswxdigit as *const ()),
            b"iswpunct" => return fn_addr(gnu_ucrt_iswpunct as *const ()),
            b"iswprint" => return fn_addr(gnu_ucrt_iswprint as *const ()),
            b"iswcntrl" => return fn_addr(gnu_ucrt_iswcntrl as *const ()),
            b"iswgraph" => return fn_addr(gnu_ucrt_iswgraph as *const ()),
            b"iswblank" => return fn_addr(gnu_ucrt_iswblank as *const ()),
            b"iswascii" => return fn_addr(gnu_ucrt_iswascii as *const ()),
            b"_isctype" => return fn_addr(gnu_ucrt_isctype as *const ()),
            b"isalpha" => return fn_addr(gnu_ucrt_isalpha as *const ()),
            b"isdigit" => return fn_addr(gnu_ucrt_isdigit as *const ()),
            b"isalnum" => return fn_addr(gnu_ucrt_isalnum as *const ()),
            b"isspace" => return fn_addr(gnu_ucrt_isspace as *const ()),
            b"isupper" => return fn_addr(gnu_ucrt_isupper as *const ()),
            b"islower" => return fn_addr(gnu_ucrt_islower as *const ()),
            b"isxdigit" => return fn_addr(gnu_ucrt_isxdigit as *const ()),
            b"ispunct" => return fn_addr(gnu_ucrt_ispunct as *const ()),
            b"isprint" => return fn_addr(gnu_ucrt_isprint as *const ()),
            b"iscntrl" => return fn_addr(gnu_ucrt_iscntrl as *const ()),
            b"isgraph" => return fn_addr(gnu_ucrt_isgraph as *const ()),
            b"isblank" => return fn_addr(gnu_ucrt_isblank as *const ()),
            b"isascii" | b"__isascii" => return fn_addr(gnu_ucrt_isascii as *const ()),
            b"strcpy" => return fn_addr(gnu_ucrt_strcpy as *const ()),
            b"strcat" => return fn_addr(gnu_ucrt_strcat as *const ()),
            b"strncat" => return fn_addr(gnu_ucrt_strncat as *const ()),
            b"strpbrk" => return fn_addr(gnu_ucrt_strpbrk as *const ()),
            b"strspn" => return fn_addr(gnu_ucrt_strspn as *const ()),
            b"strcspn" => return fn_addr(gnu_ucrt_strcspn as *const ()),
            b"strtok" => return fn_addr(gnu_ucrt_strtok as *const ()),
            b"strtok_s" | b"strtok_r" => return fn_addr(gnu_ucrt_strtok_s as *const ()),
            b"_stricmp" | b"strcasecmp" | b"_strcmpi" => return fn_addr(gnu_ucrt_stricmp as *const ()),
            b"_strnicmp" | b"strncasecmp" => return fn_addr(gnu_ucrt_strnicmp as *const ()),
            b"_strlwr" => return fn_addr(gnu_ucrt_strlwr as *const ()),
            b"_strupr" => return fn_addr(gnu_ucrt_strupr as *const ()),
            b"_strrev" => return fn_addr(gnu_ucrt_strrev as *const ()),
            b"_wcsrev" => return fn_addr(gnu_ucrt_wcsrev as *const ()),
            b"strtod" | b"strtold" => return fn_addr(gnu_ucrt_strtod as *const ()),
            b"strtof" => return fn_addr(gnu_ucrt_strtof as *const ()),
            b"_strtoi64" => return fn_addr(gnu_ucrt_strtoll as *const ()),
            b"_strtoui64" => return fn_addr(gnu_ucrt_strtoull as *const ()),
            b"atof" => return fn_addr(gnu_ucrt_atof as *const ()),
            b"_itow" | b"_ltow" => return fn_addr(gnu_ucrt_itow as *const ()),
            b"_ultow" => return fn_addr(gnu_ucrt_ultow as *const ()),
            b"_i64tow" => return fn_addr(gnu_ucrt_i64tow as *const ()),
            b"_ui64tow" => return fn_addr(gnu_ucrt_ui64tow as *const ()),
            b"_itow_s" | b"_ltow_s" => return fn_addr(gnu_ucrt_itow_s as *const ()),
            b"_ultow_s" => return fn_addr(gnu_ucrt_ultow_s as *const ()),
            b"_i64tow_s" => return fn_addr(gnu_ucrt_i64tow_s as *const ()),
            b"_ui64tow_s" => return fn_addr(gnu_ucrt_ui64tow_s as *const ()),
            b"_itoa" | b"_ltoa" => return fn_addr(gnu_ucrt_itoa as *const ()),
            b"_i64toa" => return fn_addr(gnu_ucrt_i64toa as *const ()),
            b"_ui64toa" => return fn_addr(gnu_ucrt_ui64toa as *const ()),
            b"_itoa_s" | b"_ltoa_s" => return fn_addr(gnu_ucrt_itoa_s as *const ()),
            b"_ultoa_s" => return fn_addr(gnu_ucrt_ultoa_s as *const ()),
            b"_i64toa_s" => return fn_addr(gnu_ucrt_i64toa_s as *const ()),
            b"_ui64toa_s" => return fn_addr(gnu_ucrt_ui64toa_s as *const ()),
            b"qsort" => return fn_addr(gnu_ucrt_qsort as *const ()),
            b"qsort_s" => return fn_addr(gnu_ucrt_qsort_s as *const ()),
            b"bsearch" => return fn_addr(gnu_ucrt_bsearch as *const ()),
            b"bsearch_s" => return fn_addr(gnu_ucrt_bsearch_s as *const ()),
            b"abs" | b"labs" => return fn_addr(gnu_ucrt_abs as *const ()),
            b"llabs" | b"_abs64" => return fn_addr(gnu_ucrt_llabs as *const ()),
            b"div" | b"ldiv" => return fn_addr(gnu_ucrt_div as *const ()),
            b"lldiv" => return fn_addr(gnu_ucrt_lldiv as *const ()),
            b"rand" => return fn_addr(gnu_ucrt_rand as *const ()),
            b"srand" => return fn_addr(gnu_ucrt_srand as *const ()),
            b"__daylight" | b"__p__daylight" => return fn_addr(gnu_ucrt_p_daylight as *const ()),
            b"__timezone" | b"__p__timezone" => return fn_addr(gnu_ucrt_p_timezone as *const ()),
            b"__tzname" | b"__p__tzname" => return fn_addr(gnu_ucrt_p_tzname as *const ()),
            b"_daylight" => return gnu_ucrt_p_daylight() as usize,
            b"_timezone" => return gnu_ucrt_p_timezone() as usize,
            b"_tzname" => return gnu_ucrt_p_tzname() as usize,
            b"_get_daylight" => return fn_addr(gnu_ucrt_get_daylight as *const ()),
            b"_get_timezone" => return fn_addr(gnu_ucrt_get_timezone as *const ()),
            b"_get_tzname" => return fn_addr(gnu_ucrt_get_tzname as *const ()),
            b"_tzset" | b"tzset" => return fn_addr(gnu_ucrt_tzset as *const ()),
            b"time" | b"_time64" => return fn_addr(gnu_ucrt_time64 as *const ()),
            b"_time32" => return fn_addr(gnu_ucrt_time32 as *const ()),
            b"clock" => return fn_addr(gnu_ucrt_clock as *const ()),
            b"difftime" | b"_difftime64" => return fn_addr(gnu_ucrt_difftime64 as *const ()),
            b"_difftime32" => return fn_addr(gnu_ucrt_difftime32 as *const ()),
            b"localtime" | b"_localtime64" | b"_localtime32" => return fn_addr(gnu_ucrt_localtime64 as *const ()),
            b"localtime_s" | b"_localtime64_s" => return fn_addr(gnu_ucrt_localtime64_s as *const ()),
            b"_localtime32_s" => return fn_addr(gnu_ucrt_localtime32_s as *const ()),
            b"gmtime" | b"_gmtime64" | b"_gmtime32" => return fn_addr(gnu_ucrt_gmtime64 as *const ()),
            b"gmtime_s" | b"_gmtime64_s" => return fn_addr(gnu_ucrt_gmtime64_s as *const ()),
            b"_gmtime32_s" => return fn_addr(gnu_ucrt_gmtime32_s as *const ()),
            b"mktime" | b"_mktime64" | b"_mkgmtime" | b"_mkgmtime64" => return fn_addr(gnu_ucrt_mktime64 as *const ()),
            b"_mktime32" | b"_mkgmtime32" => return fn_addr(gnu_ucrt_mktime32 as *const ()),
            b"asctime" => return fn_addr(gnu_ucrt_asctime as *const ()),
            b"asctime_s" => return fn_addr(gnu_ucrt_asctime_s as *const ()),
            b"ctime" | b"_ctime64" | b"_ctime32" => return fn_addr(gnu_ucrt_ctime64 as *const ()),
            b"ctime_s" | b"_ctime64_s" | b"_ctime32_s" => return fn_addr(gnu_ucrt_ctime64_s as *const ()),
            b"_ftime" | b"_ftime64" => return fn_addr(gnu_ucrt_ftime64 as *const ()),
            b"_ftime32" => return fn_addr(gnu_ucrt_ftime32 as *const ()),
            b"_ftime64_s" | b"_ftime32_s" => return fn_addr(gnu_ucrt_ftime64_s as *const ()),
            b"timespec_get" | b"_timespec64_get" => return fn_addr(gnu_ucrt_timespec_get as *const ()),
            b"fgets" => return fn_addr(gnu_ucrt_fgets as *const ()),
            b"fgetws" => return fn_addr(gnu_ucrt_fgetws as *const ()),
            b"fputws" => return fn_addr(gnu_ucrt_fputws as *const ()),
            b"_putws" => return fn_addr(gnu_ucrt_putws as *const ()),
            b"feof" => return fn_addr(gnu_ucrt_feof as *const ()),
            b"ferror" => return fn_addr(gnu_ucrt_ferror as *const ()),
            b"clearerr" | b"clearerr_s" => return fn_addr(gnu_ucrt_clearerr as *const ()),
            b"rewind" => return fn_addr(gnu_ucrt_rewind as *const ()),
            b"freopen" => return fn_addr(gnu_ucrt_freopen as *const ()),
            b"freopen_s" => return fn_addr(gnu_ucrt_freopen_s as *const ()),
            b"_wfreopen" => return fn_addr(gnu_ucrt_wfreopen as *const ()),
            b"_wfreopen_s" => return fn_addr(gnu_ucrt_wfreopen_s as *const ()),
            b"_fsopen" => return fn_addr(gnu_ucrt_fsopen as *const ()),
            b"_wfsopen" => return fn_addr(gnu_ucrt_wfsopen as *const ()),
            b"_wfdopen" => return fn_addr(gnu_ucrt_wfdopen as *const ()),
            b"tmpfile" => return fn_addr(gnu_ucrt_tmpfile as *const ()),
            b"tmpfile_s" => return fn_addr(gnu_ucrt_tmpfile_s as *const ()),
            b"tmpnam" | b"_tempnam" => return fn_addr(gnu_ucrt_tmpnam as *const ()),
            b"_wtempnam" | b"_wtmpnam" => return fn_addr(gnu_ucrt_wtempnam as *const ()),
            b"perror" => return fn_addr(gnu_ucrt_perror as *const ()),
            b"_wperror" => return fn_addr(gnu_ucrt_wperror as *const ()),
            b"setbuf" => return fn_addr(gnu_ucrt_setbuf as *const ()),
            b"getchar" => return fn_addr(gnu_ucrt_getchar as *const ()),
            b"getwchar" => return fn_addr(gnu_ucrt_getwchar as *const ()),
            b"putwchar" => return fn_addr(gnu_ucrt_putwchar as *const ()),
            b"_stat" | b"_stat64" => return fn_addr(gnu_ucrt_stat64 as *const ()),
            b"_stat64i32" | b"_stat32" | b"_stat32i64" => return fn_addr(gnu_ucrt_stat64i32 as *const ()),
            b"_wstat" | b"_wstat64" => return fn_addr(gnu_ucrt_wstat64 as *const ()),
            b"_wstat64i32" | b"_wstat32" | b"_wstat32i64" => return fn_addr(gnu_ucrt_wstat64i32 as *const ()),
            b"_fstati64" | b"_fstat32i64" => return fn_addr(gnu_ucrt_fstat64 as *const ()),
            b"_fstat32" => return fn_addr(gnu_ucrt_fstat64i32 as *const ()),
            b"_open" | b"open" | b"_sopen" => return fn_addr(gnu_ucrt_open as *const ()),
            b"_wopen" | b"_wsopen" => return fn_addr(gnu_ucrt_wopen as *const ()),
            b"_sopen_s" => return fn_addr(gnu_ucrt_sopen_s as *const ()),
            b"_wsopen_s" => return fn_addr(gnu_ucrt_wsopen_s as *const ()),
            b"_creat" | b"creat" => return fn_addr(gnu_ucrt_creat as *const ()),
            b"_wcreat" => return fn_addr(gnu_ucrt_wcreat as *const ()),
            b"_close" | b"close" => return fn_addr(gnu_ucrt_close as *const ()),
            b"_dup" | b"dup" => return fn_addr(gnu_ucrt_dup as *const ()),
            b"_dup2" | b"dup2" => return fn_addr(gnu_ucrt_dup2 as *const ()),
            b"_lseek" | b"lseek" => return fn_addr(gnu_ucrt_lseek as *const ()),
            b"_commit" => return fn_addr(gnu_ucrt_commit as *const ()),
            b"_isatty" | b"isatty" => return fn_addr(gnu_ucrt_isatty as *const ()),
            b"_pipe" => return fn_addr(gnu_ucrt_pipe as *const ()),
            b"_eof" => return fn_addr(gnu_ucrt_eof as *const ()),
            b"_filelength" => return fn_addr(gnu_ucrt_filelength as *const ()),
            b"_filelengthi64" => return fn_addr(gnu_ucrt_filelengthi64 as *const ()),
            b"_chsize" => return fn_addr(gnu_ucrt_chsize as *const ()),
            b"_chsize_s" => return fn_addr(gnu_ucrt_chsize_s as *const ()),
            b"_locking" => return fn_addr(gnu_ucrt_locking as *const ()),
            b"_getcwd" | b"getcwd" => return fn_addr(gnu_ucrt_getcwd as *const ()),
            b"_wgetcwd" => return fn_addr(gnu_ucrt_wgetcwd as *const ()),
            b"_getdcwd" => return fn_addr(gnu_ucrt_getdcwd as *const ()),
            b"_wgetdcwd" => return fn_addr(gnu_ucrt_wgetdcwd as *const ()),
            b"_chdir" | b"chdir" => return fn_addr(gnu_ucrt_chdir as *const ()),
            b"_wchdir" => return fn_addr(gnu_ucrt_wchdir as *const ()),
            b"_mkdir" | b"mkdir" => return fn_addr(gnu_ucrt_mkdir as *const ()),
            b"_wmkdir" => return fn_addr(gnu_ucrt_wmkdir as *const ()),
            b"_rmdir" | b"rmdir" => return fn_addr(gnu_ucrt_rmdir as *const ()),
            b"_wrmdir" => return fn_addr(gnu_ucrt_wrmdir as *const ()),
            b"_access" | b"access" => return fn_addr(gnu_ucrt_access as *const ()),
            b"_waccess" => return fn_addr(gnu_ucrt_waccess as *const ()),
            b"_access_s" => return fn_addr(gnu_ucrt_access_s as *const ()),
            b"_waccess_s" => return fn_addr(gnu_ucrt_waccess_s as *const ()),
            b"_chmod" | b"chmod" => return fn_addr(gnu_ucrt_chmod as *const ()),
            b"_wchmod" => return fn_addr(gnu_ucrt_wchmod as *const ()),
            b"rename" => return fn_addr(gnu_ucrt_rename as *const ()),
            b"_wrename" => return fn_addr(gnu_ucrt_wrename as *const ()),
            b"_wremove" | b"_wunlink" => return fn_addr(gnu_ucrt_wremove as *const ()),
            b"_fullpath" => return fn_addr(gnu_ucrt_fullpath as *const ()),
            b"_wfullpath" => return fn_addr(gnu_ucrt_wfullpath as *const ()),
            b"_splitpath" => return fn_addr(gnu_ucrt_splitpath as *const ()),
            b"_splitpath_s" => return fn_addr(gnu_ucrt_splitpath_s as *const ()),
            b"_wsplitpath" => return fn_addr(gnu_ucrt_wsplitpath as *const ()),
            b"_wsplitpath_s" => return fn_addr(gnu_ucrt_wsplitpath_s as *const ()),
            b"_makepath" => return fn_addr(gnu_ucrt_makepath as *const ()),
            b"_makepath_s" => return fn_addr(gnu_ucrt_makepath_s as *const ()),
            b"_wmakepath" => return fn_addr(gnu_ucrt_wmakepath as *const ()),
            b"_wmakepath_s" => return fn_addr(gnu_ucrt_wmakepath_s as *const ()),
            b"_wgetenv" => return fn_addr(gnu_ucrt_wgetenv as *const ()),
            b"_wgetenv_s" => return fn_addr(gnu_ucrt_wgetenv_s as *const ()),
            b"getenv_s" => return fn_addr(gnu_ucrt_getenv_s as *const ()),
            b"_dupenv_s" => return fn_addr(gnu_ucrt_dupenv_s as *const ()),
            b"_wdupenv_s" => return fn_addr(gnu_ucrt_wdupenv_s as *const ()),
            b"_findfirst" | b"_findfirst64" | b"_findfirst64i32" => return fn_addr(gnu_ucrt_findfirst64 as *const ()),
            b"_wfindfirst" | b"_wfindfirst64" | b"_wfindfirst64i32" => return fn_addr(gnu_ucrt_wfindfirst64 as *const ()),
            b"_findnext" | b"_findnext64" | b"_findnext64i32" => return fn_addr(gnu_ucrt_findnext64 as *const ()),
            b"_wfindnext" | b"_wfindnext64" | b"_wfindnext64i32" => return fn_addr(gnu_ucrt_wfindnext64 as *const ()),
            b"_findclose" => return fn_addr(gnu_ucrt_findclose as *const ()),
            b"ConvertFiberToThread" => return fn_addr(gnu_k32_convert_fiber_to_thread as *const ()),
            b"ConvertThreadToFiberEx" | b"ConvertThreadToFiber" => return fn_addr(gnu_k32_convert_thread_to_fiber_ex as *const ()),
            b"CreateFiberEx" | b"CreateFiber" => return fn_addr(gnu_k32_create_fiber_ex as *const ()),
            b"DeleteFiber" => return fn_addr(gnu_k32_delete_fiber as *const ()),
            b"SwitchToFiber" => return fn_addr(gnu_k32_switch_to_fiber as *const ()),
            b"InitializeProcThreadAttributeList" => return fn_addr(gnu_k32_initialize_proc_thread_attribute_list as *const ()),
            b"UpdateProcThreadAttribute" => return fn_addr(gnu_k32_update_proc_thread_attribute as *const ()),
            b"DeleteProcThreadAttributeList" => return fn_addr(gnu_k32_delete_proc_thread_attribute_list as *const ()),
            b"GetActiveProcessorCount" | b"GetMaximumProcessorCount" => return fn_addr(gnu_k32_get_active_processor_count as *const ()),
            b"GetActiveProcessorGroupCount" | b"GetMaximumProcessorGroupCount" => return fn_addr(gnu_k32_get_active_processor_group_count as *const ()),
            b"GetComputerNameExW" => return fn_addr(gnu_k32_get_computer_name_ex_w as *const ()),
            b"GetComputerNameExA" => return fn_addr(gnu_k32_get_computer_name_ex_a as *const ()),
            b"DnsHostnameToComputerNameW" => return fn_addr(gnu_k32_get_computer_name_w as *const ()),
            b"GetComputerNameA" | b"DnsHostnameToComputerNameA" => return fn_addr(gnu_k32_get_computer_name_a as *const ()),
            b"GetSystemTimeAdjustment" => return fn_addr(gnu_k32_get_system_time_adjustment as *const ()),
            b"SetSystemTime" | b"SetLocalTime" => return fn_addr(gnu_k32_set_system_time as *const ()),
            b"NeedCurrentDirectoryForExePathW" => return fn_addr(gnu_k32_need_current_directory_for_exe_path_w as *const ()),
            b"NeedCurrentDirectoryForExePathA" => return fn_addr(gnu_k32_need_current_directory_for_exe_path_a as *const ()),
            b"PssCaptureSnapshot" => return fn_addr(gnu_k32_pss_capture_snapshot as *const ()),
            b"PssFreeSnapshot" => return fn_addr(gnu_k32_pss_free_snapshot as *const ()),
            b"PssQuerySnapshot" => return fn_addr(gnu_k32_pss_query_snapshot as *const ()),
            b"Beep" => return fn_addr(gnu_k32_beep as *const ()),
            b"MulDiv" => return fn_addr(gnu_k32_mul_div as *const ()),
            b"SetThreadExecutionState" => return fn_addr(gnu_k32_set_thread_execution_state as *const ()),
            b"__intrinsic_setjmpex" | b"_setjmpex" | b"setjmp" => return fn_addr(gnu_ucrt_intrinsic_setjmp as *const ()),
            b"__doserrno" => return fn_addr(gnu_ucrt_doserrno as *const ()),
            b"_get_doserrno" => return fn_addr(gnu_ucrt_get_doserrno as *const ()),
            b"_set_doserrno" => return fn_addr(gnu_ucrt_set_doserrno as *const ()),
            b"__sys_errlist" => return fn_addr(gnu_ucrt_sys_errlist as *const ()),
            b"__sys_nerr" => return fn_addr(gnu_ucrt_sys_nerr as *const ()),
            b"_kbhit" | b"kbhit" => return fn_addr(gnu_ucrt_kbhit as *const ()),
            b"getch" => return fn_addr(gnu_ucrt_getch as *const ()),
            b"_getche" | b"getche" => return fn_addr(gnu_ucrt_getche as *const ()),
            b"_getwch" => return fn_addr(gnu_ucrt_getwch as *const ()),
            b"_getwche" => return fn_addr(gnu_ucrt_getwche as *const ()),
            b"_putch" | b"putch" => return fn_addr(gnu_ucrt_putch as *const ()),
            b"_putwch" => return fn_addr(gnu_ucrt_putwch as *const ()),
            b"_ungetch" | b"ungetch" => return fn_addr(gnu_ucrt_ungetch as *const ()),
            b"_ungetwch" => return fn_addr(gnu_ucrt_ungetwch as *const ()),
            b"_heapmin" => return fn_addr(gnu_ucrt_heapmin as *const ()),
            b"_aligned_realloc" => return fn_addr(gnu_ucrt_aligned_realloc as *const ()),
            b"_aligned_recalloc" => return fn_addr(gnu_ucrt_aligned_recalloc as *const ()),
            b"_aligned_msize" => return fn_addr(gnu_ucrt_aligned_msize as *const ()),
            b"mbrlen" => return fn_addr(gnu_ucrt_mbrlen as *const ()),
            b"_isctype_l" => return fn_addr(gnu_ucrt_isctype_l as *const ()),
            b"_iswalpha_l" => return fn_addr(gnu_ucrt_iswalpha_l as *const ()),
            b"_iswalnum_l" => return fn_addr(gnu_ucrt_iswalnum_l as *const ()),
            b"_iswblank_l" => return fn_addr(gnu_ucrt_iswblank_l as *const ()),
            b"_iswcntrl_l" => return fn_addr(gnu_ucrt_iswcntrl_l as *const ()),
            b"_iswctype_l" => return fn_addr(gnu_ucrt_iswctype_l as *const ()),
            b"_iswdigit_l" => return fn_addr(gnu_ucrt_iswdigit_l as *const ()),
            b"_iswgraph_l" => return fn_addr(gnu_ucrt_iswgraph_l as *const ()),
            b"_iswlower_l" => return fn_addr(gnu_ucrt_iswlower_l as *const ()),
            b"_iswprint_l" => return fn_addr(gnu_ucrt_iswprint_l as *const ()),
            b"_iswpunct_l" => return fn_addr(gnu_ucrt_iswpunct_l as *const ()),
            b"_iswspace_l" => return fn_addr(gnu_ucrt_iswspace_l as *const ()),
            b"_iswupper_l" => return fn_addr(gnu_ucrt_iswupper_l as *const ()),
            b"_iswxdigit_l" => return fn_addr(gnu_ucrt_iswxdigit_l as *const ()),
            b"_towlower_l" => return fn_addr(gnu_ucrt_towlower_l as *const ()),
            b"_towupper_l" => return fn_addr(gnu_ucrt_towupper_l as *const ()),
            b"_tolower_l" => return fn_addr(gnu_ucrt_tolower_l as *const ()),
            b"_toupper_l" => return fn_addr(gnu_ucrt_toupper_l as *const ()),
            b"_wcscoll_l" => return fn_addr(gnu_ucrt_wcscoll_l as *const ()),
            b"_wcsicoll" | b"_wcsicoll_l" => return fn_addr(gnu_ucrt_wcsicoll_l as *const ()),
            b"_wcsncoll" | b"_wcsncoll_l" => return fn_addr(gnu_ucrt_wcsncoll_l as *const ()),
            b"_wcsnicoll" | b"_wcsnicoll_l" => return fn_addr(gnu_ucrt_wcsnicoll_l as *const ()),
            b"_strcoll_l" => return fn_addr(gnu_ucrt_strcoll_l as *const ()),
            b"_stricoll" | b"_stricoll_l" => return fn_addr(gnu_ucrt_stricoll_l as *const ()),
            b"_wcsxfrm_l" => return fn_addr(gnu_ucrt_wcsxfrm_l as *const ()),
            b"_strxfrm_l" => return fn_addr(gnu_ucrt_strxfrm_l as *const ()),
            b"_strtoi64_l" | b"_strtoll_l" => return fn_addr(gnu_ucrt_strtoi64_l as *const ()),
            b"_strtoui64_l" | b"_strtoull_l" => return fn_addr(gnu_ucrt_strtoui64_l as *const ()),
            b"_strtol_l" => return fn_addr(gnu_ucrt_strtol_l as *const ()),
            b"_strtoul_l" => return fn_addr(gnu_ucrt_strtoul_l as *const ()),
            b"_strtod_l" => return fn_addr(gnu_ucrt_strtod_l as *const ()),
            b"_strtof_l" => return fn_addr(gnu_ucrt_strtof_l as *const ()),
            b"_wcstoi64_l" | b"_wcstoll_l" => return fn_addr(gnu_ucrt_wcstoi64_l as *const ()),
            b"_wcstoui64_l" | b"_wcstoull_l" => return fn_addr(gnu_ucrt_wcstoui64_l as *const ()),
            b"_wcstol_l" => return fn_addr(gnu_ucrt_wcstol_l as *const ()),
            b"_wcstoul_l" => return fn_addr(gnu_ucrt_wcstoul_l as *const ()),
            b"_wcstod_l" => return fn_addr(gnu_ucrt_wcstod_l as *const ()),
            b"_wcstof_l" => return fn_addr(gnu_ucrt_wcstof_l as *const ()),
            b"___lc_codepage_func" => return fn_addr(gnu_ucrt_lc_codepage_func as *const ()),
            b"__pctype_func" | b"__pwctype_func" => return fn_addr(gnu_ucrt_pctype_func as *const ()),
            b"_create_locale" => return fn_addr(gnu_ucrt_create_locale as *const ()),
            b"_wcreate_locale" => return fn_addr(gnu_ucrt_wcreate_locale as *const ()),
            b"_free_locale" => return fn_addr(gnu_ucrt_free_locale as *const ()),
            b"_get_current_locale" => return fn_addr(gnu_ucrt_get_current_locale as *const ()),
            b"_mbtowc_l" => return fn_addr(gnu_ucrt_mbtowc_l as *const ()),
            b"_wctomb_l" => return fn_addr(gnu_ucrt_wctomb_l as *const ()),
            b"_wctomb_s_l" => return fn_addr(gnu_ucrt_wctomb_s_l as *const ()),
            b"_mbstowcs_l" => return fn_addr(gnu_ucrt_mbstowcs_l as *const ()),
            b"_mbstowcs_s_l" => return fn_addr(gnu_ucrt_mbstowcs_s_l as *const ()),
            b"_wcstombs_l" => return fn_addr(gnu_ucrt_wcstombs_l as *const ()),
            b"_wcstombs_s_l" => return fn_addr(gnu_ucrt_wcstombs_s_l as *const ()),
            b"wcsicmp" => return fn_addr(gnu_ucrt_wcsicmp as *const ()),
            b"wcsnicmp" => return fn_addr(gnu_ucrt_wcsnicmp as *const ()),
            b"wcslwr" => return fn_addr(gnu_ucrt_wcslwr as *const ()),
            b"wcsupr" => return fn_addr(gnu_ucrt_wcsupr as *const ()),
            b"strerror_s" | b"_strerror_s" => return fn_addr(gnu_ucrt_strerror_s as *const ()),
            b"_wcserror" | b"__wcserror" => return fn_addr(gnu_ucrt_wcserror as *const ()),
            b"_wcserror_s" | b"__wcserror_s" => return fn_addr(gnu_ucrt_wcserror_s as *const ()),
            b"__dstbias" | b"_p__dstbias" => return fn_addr(gnu_ucrt_p_dstbias as *const ()),
            b"_get_dstbias" => return fn_addr(gnu_ucrt_get_dstbias as *const ()),
            b"fgetpos" => return fn_addr(gnu_ucrt_fgetpos as *const ()),
            b"fsetpos" => return fn_addr(gnu_ucrt_fsetpos as *const ()),
            b"_wtmpnam_s" => return fn_addr(gnu_ucrt_wtmpnam as *const ()),
            b"_popen" | b"popen" => return fn_addr(gnu_ucrt_popen as *const ()),
            b"_pclose" | b"pclose" => return fn_addr(gnu_ucrt_pclose as *const ()),
            b"_telli64" => return fn_addr(gnu_ucrt_telli64 as *const ()),
            b"setmode" => return fn_addr(gnu_ucrt_setmode as *const ()),
            b"_getdrive" => return fn_addr(gnu_ucrt_getdrive as *const ()),
            b"_chdrive" => return fn_addr(gnu_ucrt_chdrive as *const ()),
            b"_getdrives" => return fn_addr(gnu_ucrt_getdrives as *const ()),
            b"putenv" => return fn_addr(gnu_ucrt_putenv as *const ()),
            b"_searchenv_s" => return fn_addr(gnu_ucrt_searchenv_s as *const ()),
            b"_searchenv" => return fn_addr(gnu_ucrt_searchenv as *const ()),
            b"_wsearchenv_s" => return fn_addr(gnu_ucrt_wsearchenv_s as *const ()),
            b"_wsearchenv" => return fn_addr(gnu_ucrt_wsearchenv as *const ()),
            b"system" => return fn_addr(gnu_ucrt_system as *const ()),
            b"_wsystem" => return fn_addr(gnu_ucrt_wsystem as *const ()),
            b"_spawnv" | b"_spawnve" | b"_spawnvp" | b"_spawnvpe" | b"_spawnl" | b"_spawnle" | b"_spawnlp" | b"_spawnlpe" | b"_wspawnv" | b"_wspawnve" | b"_wspawnvp" | b"_wspawnvpe" | b"_wspawnl" | b"_wspawnle" | b"_wspawnlp" | b"_wspawnlpe" => return fn_addr(gnu_ucrt_spawn_stub as *const ()),
            b"_execv" | b"_execve" | b"_execvp" | b"_execvpe" | b"_execl" | b"_execle" | b"_execlp" | b"_execlpe" | b"_wexecv" | b"_wexecve" | b"_wexecvp" | b"_wexecvpe" | b"_wexecl" | b"_wexecle" | b"_wexeclp" | b"_wexeclpe" => return fn_addr(gnu_ucrt_exec_stub as *const ()),
            b"_cwait" | b"cwait" => return fn_addr(gnu_ucrt_cwait as *const ()),
            b"_sleep" => return fn_addr(gnu_ucrt_sleep as *const ()),
            b"_beep" => return fn_addr(gnu_ucrt_beep as *const ()),
            b"_byteswap_ushort" => return fn_addr(gnu_ucrt_byteswap_ushort as *const ()),
            b"_byteswap_ulong" => return fn_addr(gnu_ucrt_byteswap_ulong as *const ()),
            b"_byteswap_uint64" => return fn_addr(gnu_ucrt_byteswap_uint64 as *const ()),
            b"_rotl" | b"_lrotl" => return fn_addr(gnu_ucrt_rotl as *const ()),
            b"_rotr" | b"_lrotr" => return fn_addr(gnu_ucrt_rotr as *const ()),
            b"_rotl64" => return fn_addr(gnu_ucrt_rotl64 as *const ()),
            b"_rotr64" => return fn_addr(gnu_ucrt_rotr64 as *const ()),
            b"_swab" | b"swab" => return fn_addr(gnu_ucrt_swab as *const ()),
            b"_memccpy" | b"memccpy" => return fn_addr(gnu_ucrt_memccpy as *const ()),
            b"_memicmp" | b"memicmp" => return fn_addr(gnu_ucrt_memicmp as *const ()),
            b"hypotf" | b"_hypotf" => return fn_addr(gnu_ucrt_hypotf as *const ()),
            b"copysign" | b"_copysign" => return fn_addr(gnu_ucrt_copysign as *const ()),
            b"copysignf" | b"_copysignf" => return fn_addr(gnu_ucrt_copysignf as *const ()),
            b"_isnan" | b"isnan" => return fn_addr(gnu_ucrt_isnan as *const ()),
            b"_isnanf" | b"isnanf" => return fn_addr(gnu_ucrt_isnanf as *const ()),
            b"_finite" | b"finite" => return fn_addr(gnu_ucrt_finite as *const ()),
            b"_finitef" | b"finitef" => return fn_addr(gnu_ucrt_finitef as *const ()),
            b"_fpclass" => return fn_addr(gnu_ucrt_fpclass as *const ()),
            b"_fpclassf" => return fn_addr(gnu_ucrt_fpclassf as *const ()),
            b"_statusfp" | b"_clearfp" => return fn_addr(gnu_ucrt_statusfp as *const ()),
            b"wcrtomb_s" => return fn_addr(gnu_ucrt_wcrtomb_s as *const ()),
            _ => {}
        }

        let nt_sym = lookup_cole_nt_symbol(name);
        if nt_sym != 0 {
            return nt_sym;
        }
        let adv_sym = lookup_cole_advapi_symbol(name);
        if adv_sym != 0 {
            return adv_sym;
        }
        let net_sym = lookup_cole_net_symbol(name);
        if net_sym != 0 {
            return net_sym;
        }
        let ole_sym = lookup_cole_ole_symbol(name);
        if ole_sym != 0 {
            return ole_sym;
        }
        let dbg_sym = lookup_cole_dbg_symbol(name);
        if dbg_sym != 0 {
            return dbg_sym;
        }
        let ipc_sym = lookup_cole_ipc_symbol(name);
        if ipc_sym != 0 {
            return ipc_sym;
        }
        let tls_sym = lookup_cole_tls_symbol(name);
        if tls_sym != 0 {
            return tls_sym;
        }

        if name.starts_with(b"Nt") || name.starts_with(b"Zw") {
            let nt_addr = lookup_ntsup_symbol(name);
            if nt_addr != 0 {
                return nt_addr;
            }
        }

        let ui_addr = lookup_cole_ui_symbol(name);
        if ui_addr != 0 {
            return ui_addr;
        }

        let audio_addr = lookup_cole_audio_symbol(name);
        if audio_addr != 0 {
            return audio_addr;
        }

        if name.starts_with(b"wgl") || name.starts_with(b"gl") || name.starts_with(b"vk") {
            let gl_addr = lookup_cole_gl_symbol(name);
            if gl_addr != 0 {
                return gl_addr;
            }
        }

        let bare_name = if name.len() > 1 && name[0] == b'_' { &name[1..] } else { name };
        let is_wide_incompatible = bare_name.starts_with(b"wcs")
            || bare_name.starts_with(b"wmem")
            || bare_name.starts_with(b"isw")
            || bare_name.starts_with(b"tow")
            || bare_name.starts_with(b"mbs")
            || bare_name.starts_with(b"mbr")
            || bare_name.starts_with(b"wcr")
            || bare_name.starts_with(b"wct")
            || bare_name.starts_with(b"mbt")
            || bare_name.starts_with(b"swprintf")
            || bare_name.starts_with(b"vswprintf")
            || bare_name.starts_with(b"fwprintf")
            || bare_name.starts_with(b"vfwprintf")
            || bare_name.starts_with(b"wprintf")
            || bare_name.starts_with(b"vwprintf")
            || bare_name.starts_with(b"swscanf")
            || bare_name.starts_with(b"vswscanf");
        if !is_wide_incompatible {
            let mut name_buf = [0u8; 128];
            let nlen = name.len().min(127);
            name_buf[..nlen].copy_from_slice(&name[..nlen]);
            name_buf[nlen] = 0;
            let p = dlsym(RTLD_DEFAULT, name_buf.as_ptr());
            if !p.is_null() {
                return crate::cole_gl::wrap_sysv64_to_win64(p as usize);
            }
            if nlen > 1 && name[0] == b'_' {
                let p2 = dlsym(RTLD_DEFAULT, name_buf.as_ptr().add(1));
                if !p2.is_null() {
                    return crate::cole_gl::wrap_sysv64_to_win64(p2 as usize);
                }
            }
        }

        if name.len() > 3 && (name.ends_with(b"WW") || name.ends_with(b"AA")) {
            let trimmed = &name[..name.len() - 1];
            let retry = resolve_gnu_coledll_symbol(trimmed);
            if retry != 0 {
                return retry;
            }
        }
        if let Ok(s) = core::str::from_utf8(name) {
            cole_log("[ld-cole] SIMBOLO NO RESUELTO: ", s);
        }
        0
    }
}

// ============================================================================
// FUNCIONES DE GLIBC (`libc.so.6`) USADAS POR EL LOADER `ld-gnu-coledll.so`
// (En `ld-gnu-coledll.so` NO existe `linux.rs`; las syscalls crudas viven en `coletitas`)
// ============================================================================

pub const MADV_DONTNEED: i32 = 4;
pub const MADV_FREE: i32 = 8;
pub const PROT_NONE: i32  = 0x0;
pub const PROT_READ: i32  = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32  = 0x4;

pub const MAP_PRIVATE: i32         = 0x02;
pub const MAP_ANONYMOUS: i32       = 0x20;
pub const MAP_FIXED_NOREPLACE: i32 = 0x100000;

pub const O_RDONLY: i32    = 0;
pub const ARCH_SET_GS: i32 = 0x1001;

pub const AT_NULL: u64           = 0;
pub const AT_BASE: u64           = 7;
pub const AT_EXECFN: u64         = 31;
pub const AT_COLE_EXE_BASE: u64  = 0xC01E_0001;
pub const AT_COLE_EXE_ENTRY: u64 = 0xC01E_0002;
pub const AT_COLE_EXE_SIZE: u64  = 0xC01E_0003;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct CTimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

unsafe extern "C" {
    pub fn open(pathname: *const u8, flags: i32, ...) -> i32;
    pub fn close(fd: i32) -> i32;
    pub fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    pub fn pread(fd: i32, buf: *mut u8, count: usize, offset: i64) -> isize;
    pub fn mmap(addr: *mut c_void, length: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
    pub fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    pub fn munmap(addr: *mut c_void, length: usize) -> i32;
    pub fn madvise(addr: *mut c_void, length: usize, advice: i32) -> i32;
    pub fn arch_prctl(code: i32, addr: usize) -> i32;
    pub fn getpid() -> i32;
    pub fn gettid() -> i32;
    pub fn clock_gettime(clk_id: i32, tp: *mut CTimeSpec) -> i32;
    pub fn nanosleep(req: *const CTimeSpec, rem: *mut CTimeSpec) -> i32;
}

#[inline(always)]
pub fn is_mmap_error(p: *mut c_void) -> bool {
    p.is_null() || (p as usize) == usize::MAX
}

#[inline(always)]
pub fn libc_exit(code: i32) -> ! {
    unsafe {
        let _ = fflush(core::ptr::null_mut());
        _exit(code)
    }
}

// ============================================================================
// Implementaciones `extern "win64"` para DXVK (MinGW-w64 UCRT, KERNEL32, ADVAPI32, NTDLL)
// ============================================================================

unsafe extern "C" {
    fn libc_fopen(path: *const u8, mode: *const u8) -> *mut c_void;
    fn libc_fdopen(fd: i32, mode: *const u8) -> *mut c_void;
    fn libc_fclose(stream: *mut c_void) -> i32;
    fn libc_fread(ptr: *mut c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize;
    fn libc_fwrite(ptr: *const c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize;
    fn libc_fgetc(stream: *mut c_void) -> i32;
    fn libc_fputc(c: i32, stream: *mut c_void) -> i32;
    fn libc_fputs(s: *const u8, stream: *mut c_void) -> i32;
    fn libc_ungetc(c: i32, stream: *mut c_void) -> i32;
    fn libc_ftello64(stream: *mut c_void) -> i64;
    fn libc_fseeko64(stream: *mut c_void, offset: i64, whence: i32) -> i32;
    fn libc_fileno(stream: *mut c_void) -> i32;
    fn libc_lseek64(fd: i32, offset: i64, whence: i32) -> i64;
    fn libc_unlink(path: *const u8) -> i32;
    fn libc_getenv(name: *const u8) -> *mut u8;
    fn libc_strerror(errnum: i32) -> *const u8;
    fn libc_strftime(s: *mut u8, max: usize, format: *const u8, tm: *const c_void) -> usize;
    fn libc_posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32;
    fn libc_strtoul(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> u64;
    fn libc_strtoull(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> u64;
    fn libc_strtol(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64;
    fn libc_strtoll(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64;
    fn libm_powf(x: f32, y: f32) -> f32;
    fn libm_cosf(x: f32) -> f32;
    fn libm_sinf(x: f32) -> f32;
    fn libm_sqrtf(x: f32) -> f32;
}

static NEXT_LUID_VAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x1000);
static RAND_S_STATE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x853C_49E6_748F_EA9B);

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ntdll_rtl_dll_shutdown_in_progress() -> u8 {
    0 // FALSE
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ntdll_nt_delay_execution(
    _alertable: u8,
    delay_interval: *const i64,
) -> i32 {
    if !delay_interval.is_null() {
        let interval = core::ptr::read_unaligned(delay_interval);
        if interval < 0 {
            let ns_total = (-interval as u64).saturating_mul(100);
            let req = CTimeSpec {
                tv_sec: (ns_total / 1_000_000_000) as i64,
                tv_nsec: (ns_total % 1_000_000_000) as i64,
            };
            let _ = nanosleep(&req, core::ptr::null_mut());
        }
    }
    0 // STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ntdll_nt_query_timer_resolution(
    min_res: *mut u32,
    max_res: *mut u32,
    cur_res: *mut u32,
) -> i32 {
    if !min_res.is_null() {
        *min_res = 156_250; // 15.625 ms en unidades de 100ns
    }
    if !max_res.is_null() {
        *max_res = 5_000; // 0.5 ms en unidades de 100ns
    }
    if !cur_res.is_null() {
        *cur_res = 10_000; // 1.0 ms en unidades de 100ns
    }
    0 // STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ntdll_nt_set_timer_resolution(
    desired_res: u32,
    _set_res: u8,
    cur_res: *mut u32,
) -> i32 {
    if !cur_res.is_null() {
        *cur_res = desired_res.clamp(5_000, 156_250);
    }
    0 // STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ntdll_wine_dbg_output(msg: *const u8) -> i32 {
    if msg.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 1024 && *msg.add(len) != 0 {
        len += 1;
    }
    if len > 0 {
        let _ = write(2, b"[dxvk] ".as_ptr(), 7);
        let _ = write(2, msg, len);
        if *msg.add(len - 1) != b'\n' {
            let _ = write(2, b"\n".as_ptr(), 1);
        }
    }
    len as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_advapi_allocate_locally_unique_id(luid: *mut u64) -> i32 {
    if luid.is_null() {
        set_last_error(87);
        return 0;
    }
    let v = NEXT_LUID_VAL.fetch_add(1, Ordering::Relaxed);
    core::ptr::write_unaligned(luid, v);
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_advapi_reg_notify_change_key_value(
    _hkey: usize,
    _watch_subtree: i32,
    _notify_filter: u32,
    _hevent: usize,
    _asynchronous: i32,
) -> i32 {
    0 // ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_create_semaphore_a(
    _attrs: *mut c_void,
    initial_count: i32,
    maximum_count: i32,
    name: *const u8,
) -> ColeHandle {
    crate::cole_ipc::create_semaphore_ipc(initial_count, maximum_count.max(initial_count.max(1)), name)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_device_io_control(
    _hdevice: ColeHandle,
    _ioctl: u32,
    _in_buf: *const c_void,
    _in_size: u32,
    _out_buf: *mut c_void,
    _out_size: u32,
    bytes_returned: *mut u32,
    _overlapped: *mut c_void,
) -> i32 {
    if !bytes_returned.is_null() {
        *bytes_returned = 0;
    }
    set_last_error(50); // ERROR_NOT_SUPPORTED
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_temp_path_a(buf_len: u32, buf: *mut u8) -> u32 {
    let tmp = b"/tmp/";
    if !buf.is_null() && buf_len as usize > tmp.len() {
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf, tmp.len());
        *buf.add(tmp.len()) = 0;
    }
    tmp.len() as u32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_temp_file_name_a(
    path_name: *const u8,
    _prefix: *const u8,
    unique: u32,
    temp_file_name: *mut u8,
) -> u32 {
    if temp_file_name.is_null() {
        return 0;
    }
    let u = if unique != 0 {
        unique
    } else {
        NEXT_LUID_VAL.fetch_add(1, Ordering::Relaxed) as u32
    };
    let mut pos = 0usize;
    if !path_name.is_null() {
        while pos < 200 && *path_name.add(pos) != 0 {
            *temp_file_name.add(pos) = *path_name.add(pos);
            pos += 1;
        }
        if pos > 0 && *temp_file_name.add(pos - 1) != b'/' && *temp_file_name.add(pos - 1) != b'\\' {
            *temp_file_name.add(pos) = b'/';
            pos += 1;
        }
    }
    let sfx = b"cole_tmp.tmp\0";
    core::ptr::copy_nonoverlapping(sfx.as_ptr(), temp_file_name.add(pos), sfx.len());
    u.max(1)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_process_id_to_session_id(
    _pid: u32,
    session_id: *mut u32,
) -> i32 {
    if session_id.is_null() {
        set_last_error(87);
        return 0;
    }
    *session_id = 1;
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_set_process_affinity_mask(
    _hprocess: ColeHandle,
    _mask: usize,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_set_thread_context(
    hthread: ColeHandle,
    ctx: *const c_void,
) -> i32 {
    if let Some(r) = crate::cole_ipc::set_remote_thread_context(hthread, ctx as *const ContextX64) {
        return r;
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ver_get_file_version_info_size(
    _filename: *const c_void,
    handle: *mut u32,
) -> u32 {
    if !handle.is_null() {
        *handle = 0;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ver_get_file_version_info(
    _filename: *const c_void,
    _handle: u32,
    _len: u32,
    _data: *mut c_void,
) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ver_query_value(
    _block: *const c_void,
    _sub_block: *const c_void,
    buf: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    if !buf.is_null() {
        *buf = core::ptr::null_mut();
    }
    if !len.is_null() {
        *len = 0;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_beginthreadex(
    security: *mut c_void,
    stack_size: u32,
    start_address: usize,
    arglist: *mut c_void,
    initflag: u32,
    thrdaddr: *mut u32,
) -> usize {
    crate::cole_sync::CreateThread(
        security,
        stack_size as usize,
        start_address,
        arglist,
        initflag,
        thrdaddr,
    ) as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_endthreadex(retval: u32) {
    crate::cole_sync::ExitThread(retval);
}

