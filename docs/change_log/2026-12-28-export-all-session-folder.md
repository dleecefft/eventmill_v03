# Export: one folder per session

Several people can use one instance. Their exports went to the same folder per tool.

- `export --all` (or `export all`) writes to
  `exports/<session name>_<session id>/[<subfolder>/]`. The ID keeps two sessions with
  the same name apart. It prints the folder and, on Cloud Storage, the download command.
- Two different files with one name both survive: the later gets its artifact ID in front.
- Results the shell saves itself (such as First Moves cards) are now written to
  `workspace/artifacts/<session id>/`. They were in one shared folder with names unique
  only to the second, so two users could overwrite each other before any export.

**Changed path:** `export --all` used `exports/<source_tool>/[<subfolder>/]`. Exporting one
artifact and the automatic export on Cloud Run still do.

**Not changed:** files that a tool names and saves itself stay in `workspace/artifacts/`.
