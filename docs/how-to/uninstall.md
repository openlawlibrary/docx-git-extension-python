# How to uninstall zippygit

This guide shows you how to remove zippygit from a machine or a repository.

## Remove it from one repository

From inside the repository:

```bash
git zippy uninstall --local
```

This removes the repository's filter configuration, zippygit's hooks and the container fetch refspecs. Documents, pointers and `refs/zippy/parts` are kept.

If the filter is also configured globally, the repository still uses it. To stop tracking documents in the repository for everyone, also remove the patterns:

```bash
git zippy untrack "*.docx"
git add .gitattributes
git commit -m "Stop storing documents with zippygit"
```

## Remove it from the machine

```bash
git zippy uninstall
```

This removes the configuration from `~/.gitconfig`. Run it inside a repository to also remove that repository's hooks and refspecs. Then delete the launcher from your `PATH` and the extension folder.

> **Caution:** Without zippygit, repositories that track documents check out pointer files instead of documents, and `git status` may show them as modified. Uninstall only on machines that no longer work with those repositories.
