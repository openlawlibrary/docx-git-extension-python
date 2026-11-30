# How to get documents out of a clone made before installing

This guide is for a repository you cloned on a machine where zippygit wasn't installed yet. Its documents contain short text files that start with `ZIPPY-POINTER` instead of document contents.

1. [Install zippygit](install.md) on the machine.

2. Delete the pointer files and check them out again. For one document:

   ```bash
   rm -f notes.docx && git checkout -- notes.docx
   ```

   For every tracked document in the repository:

   ```bash
   git ls-files -z -- '*.docx' | xargs -0 rm -f
   git checkout -- .
   ```

   Use your own tracked patterns in place of `'*.docx'` (`git zippy track` lists them).

3. Check that nothing shows as modified:

   ```bash
   git status --short
   ```

> **Note:** The text inside each pointer suggests running `git checkout -- .` straight after installing. That fails with `clean filter 'zippy' failed`, because git first tries to store the pointer text as a document. Delete the files first, as above.
