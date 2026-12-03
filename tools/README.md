# Firmware Diff & Patch Table Workflow

```
fetch -> diff -> find -> trim -> dry-run -> hardware
```

1. **fetch & diff (`./tools/fw_diff.sh <old> <new> <product>`)**: Downloads both IPSWs (or uses pre-placed `$TR4MPASS_DIFF_DIR/<build>.bin`), extracts `usr/libexec/mobileactivationd` from the rootfs DMG, and emits `code.diff`, `symbols.diff`, and `new_only.txt`.
2. **find (`./tools/find_nonce_check.py <bin> --build <build> --product <product> --out patches/<build>.plist`)**: Locates the error string (`--needle`, defaulting to `"Invalid activation nonce"`), resolves xrefs, and emits candidate conditional branches that jump to the error load.
3. **trim**: Review `patches/<build>.asm.txt`. **One branch only; the rest are decoys.** Keep only the candidate inside the `HandleActivationInfoWithSessionRequest` handler and delete the rest from `patches/<build>.plist`.
4. **dry-run & hardware**: Verify with `./build/tr4mpass patch-apply --target <bin> --build <build> --dry-run`. If hardware testing hits the next gate (e.g., certificate check or SEP-bound fields), re-run `find_nonce_check.py` with `--needle "<new error string>"`.
