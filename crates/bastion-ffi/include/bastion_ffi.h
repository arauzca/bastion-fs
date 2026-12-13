#ifndef BASTION_FFI_H
#define BASTION_FFI_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void bastion_ffi_free_string(char *ptr);
char *bastion_ffi_list_providers(void);
char *bastion_ffi_inspect_directory(const char *path, bool recursive, bool verify_headers);
char *bastion_ffi_init_vault(const char *request_json);
char *bastion_ffi_rekey_vault(const char *request_json);
char *bastion_ffi_encrypt_path(const char *path, bool recursive, bool keep_plaintext);
char *bastion_ffi_open_session_start(const char *encrypted_path, const char *app_name, bool read_only);
char *bastion_ffi_poll_session(const char *session_id);
char *bastion_ffi_submit_session_pin(const char *session_id, const char *pin_utf8);
char *bastion_ffi_close_session(const char *session_id);
char *bastion_ffi_cleanup_orphans(bool force);
char *bastion_ffi_disaster_recovery_guide(void);
char *bastion_ffi_pinentry_status(void);
char *bastion_ffi_check_token_presence(const char *current_dir);
char *bastion_ffi_lock_token_session(void);
char *bastion_ffi_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* BASTION_FFI_H */
