# How to install zippygit on a machine

This guide shows you how to set up zippygit once per machine. Each repository then sets itself up the first time zippygit runs in it, so a plain `git clone` is enough afterwards.

Install zippygit on **every** machine that adds or changes documents. A machine without it commits documents as plain files, and those show up as modified in every other clone.

## Before you start

You need:

- git 2.11 or newer (older versions work, but start one process per document)
- Python 3 with `pygit2` and `zlib-ng`
- Git LFS, if your repositories keep images in LFS
- Rust 1.89 or newer, to build the fallback helper

## Install

1. Get the extension and make the launcher executable:

   ```bash
   git clone https://github.com/openlawlibrary/docx-git-extension-python.git ~/zippygit
   chmod +x ~/zippygit/git-zippy
   ```

2. Put the launcher on your `PATH`. A symlink is fine:

   ```bash
   ln -s ~/zippygit/git-zippy ~/.local/bin/git-zippy
   ```

3. Install the Python packages. A virtual environment works; it doesn't need to be active when you use git later:

   ```bash
   python3 -m venv ~/zippygit/.venv
   ~/zippygit/.venv/bin/pip install pygit2 zlib-ng
   ```

4. Build the fallback helper:

   ```bash
   cargo build --release --manifest-path ~/zippygit/preflate-helper/Cargo.toml
   ```

   Without it, document parts that neither a compression profile nor a deduced compressor model reproduces are stored as a closest model plus a residual, which can cost more space. A document added on a machine without the helper also gets a different pointer than on a machine with it.

5. Configure git:

   ```bash
   git zippy install --python ~/zippygit/.venv/bin/python
   ```

   This writes the filter configuration to `~/.gitconfig` and records which Python to use. To configure only the repository you are in, add `--local`.

6. Check the result:

   ```bash
   git zippy env
   ```

   No line should say `MISSING`. `zlib-ng` should be 2.2.x, and `fallback` should name `preflate-rs/0.7.6`.

## If you use Git LFS

Run `git lfs install` as usual. Do it before or after `git zippy install`: zippygit replaces the hooks git-lfs writes in a repository and runs git-lfs's hook after its own.

## If a repository already has its own hooks

zippygit never overwrites a `post-commit` or `pre-push` hook it didn't write (other than git-lfs's). It prints a message saying what to add to the existing hook instead. Run `git zippy env` inside the repository to see the state of each hook.

## If you move to another Python

Run `git zippy install --python <new python>` again. The hooks call the launcher, not Python, so they keep working.

## Related

- [Commands](../reference/commands.md) has every option of `install` and `env`.
- [Configuration](../reference/configuration.md) lists what `install` writes.
- [How to uninstall zippygit](uninstall.md)
