"""Check emitted words against LLVM: assemble each word's text for the A9 and compare."""
from tests.numeric.ctxio import llvm_mc_asm
from tools.a64 import Asm


class Recorder:
    """Collects {word: text} from every Asm created inside the `with` block, helpers and inline words included."""

    def __enter__(self):
        self.asms, self.init = [], Asm.__init__

        def recording(asm):
            self.init(asm)
            self.asms.append(asm)
        Asm.__init__ = recording
        return self

    def __exit__(self, *exc):
        Asm.__init__ = self.init

    def words(self):
        return {w: t for a in self.asms for w, t in zip(a.words, a.text)}


def mismatches(words):
    """[(text, emitted, LLVM's word)]. Raises if LLVM refuses an instruction for the A9."""
    todo = sorted(words.items())
    # an external branch still has displacement 0 here, the allocator fills it in
    got = llvm_mc_asm([t.split("<")[0] + "#0" if "<" in t else t for _, t in todo], mcpu="apple-a9")
    return [(t, hex(w), hex(g)) for (w, t), g in zip(todo, got) if w != g]
