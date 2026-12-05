"""Regression tests for Batch 3: HyperDbg BYO L3 adapter, fast binary trace,
Unicorn Windows PE/SMC env + >4 KiB write trace, and Ghidra partialSubgraphEvidence.
"""
import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'adapters/x64dbg'))
sys.path.insert(0, str(ROOT / 'worker'))
sys.path.insert(0, str(ROOT / 'adapters/ghidra'))

_hspec = importlib.util.spec_from_file_location('ig5_hyperdbg_adapter', ROOT / 'adapters/hyperdbg/adapter.py')
_hmod = importlib.util.module_from_spec(_hspec)
_hspec.loader.exec_module(_hmod)
build_hyperdbg_command, probe_hyperdbg = _hmod.build_hyperdbg_command, _hmod.probe_hyperdbg
from fast_trace import read_fast_trace, write_fast_trace  # noqa: E402
from cpu_emulator import emulate_image, WRITE_TRACE_RANGE_BYTES  # noqa: E402
from memory_image import MemoryImage, MemoryRegion, PERM_READ, PERM_EXEC, PERM_WRITE  # noqa: E402
from deobfuscation_analysis import analyze_deobfuscation  # noqa: E402


class Batch3Tests(unittest.TestCase):
    def test_hyperdbg_l3_byo_probe_and_ept_commands(self):
        with tempfile.TemporaryDirectory() as d:
            fake_cli = Path(d) / 'hyperdbg-cli.exe'
            fake_cli.write_bytes(b'MZfake-hyperdbg-cli')
            sha = hashlib.sha256(fake_cli.read_bytes()).hexdigest()
            probe = probe_hyperdbg({'hyperdbgCli': str(fake_cli)}, expected_sha256=sha)
            self.assertTrue(probe['ready'])
            self.assertTrue(probe['sha256Verified'])
            self.assertFalse(probe['driverLoadedByIG5'])
            self.assertFalse(probe['hostSecurityModified'])
            bad = probe_hyperdbg({'hyperdbgCli': str(fake_cli)}, expected_sha256='0' * 64)
            self.assertFalse(bad['ready'])
            self.assertEqual(build_hyperdbg_command('ept_hook', {'ea': '0x140001000', 'pid': 1234}), '!epthook2 0x140001000 pid 1234')
            self.assertEqual(build_hyperdbg_command('ept_hook', {'ea': '0x140001000', 'mode': 'write', 'size': 16}), '!monitor w 0x140001000 0x140001010')
            self.assertEqual(build_hyperdbg_command('rdtsc_intercept', {'pid': 99}), '!tsc pid 99')

    def test_fast_binary_trace_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'sample.ig5trace'
            frames = [{'rip': 0x140001000 + i * 4, 'rsp': 0x700000, 'rax': i, 'rcx': 1, 'rdx': 2, 'rflags': 0x246} for i in range(1000)]
            meta = write_fast_trace(out, frames, bits=64, main_base=0x140000000, main_size=0x20000)
            self.assertEqual(meta['frameCount'], 1000)
            loaded = read_fast_trace(out, limit=5)
            self.assertEqual(loaded['totalFrames'], 1000)
            self.assertEqual(loaded['returnedFrames'], 5)
            self.assertEqual(loaded['frames'][0]['rip'], '0x140001000')
            self.assertEqual(loaded['frames'][4]['rax'], '0x4')

    def test_unicorn_windows_env_peb_and_smc_and_large_write_trace(self):
        self.assertGreaterEqual(WRITE_TRACE_RANGE_BYTES, 1 << 20)
        # x64: mov rax, gs:[0x60] (PEB); movzx eax, byte ptr [rax+2] (BeingDebugged -> 0); ret
        code = bytes.fromhex('65488b0425600000000fb64002c3')
        region = MemoryRegion(0x140001000, 0x1000, lambda off, sz: code[off:off + sz].ljust(sz, b'\x90'), 'text', False, PERM_READ | PERM_EXEC)
        img = MemoryImage('x86', 64, 0x140001000, [region], source='test')
        res = emulate_image(img, {'windows_env': True, 'allow_smc': True})
        self.assertTrue(res['ok'], res)
        self.assertEqual(res['return_value'], '0x0')
        self.assertEqual(res['windowsEnv']['beingDebugged'], 0)
        self.assertTrue(res['allowSmc'])

        # Test >4 KiB contiguous write trace (8192 bytes) no longer truncates!
        # mov rdi, 0x140002000; mov rcx, 0x2000; mov al, 0x5a; rep stosb; ret
        unpack_code = bytes.fromhex('48bf002000400100000048c7c100200000b05af3aac3')
        r_code = MemoryRegion(0x140001000, 0x1000, lambda off, sz: unpack_code[off:off + sz].ljust(sz, b'\x90'), 'code', False, PERM_READ | PERM_EXEC)
        r_dst = MemoryRegion(0x140002000, 0x3000, lambda off, sz: b'\x00' * sz, 'dst', False, PERM_READ | PERM_WRITE)
        img2 = MemoryImage('x86', 64, 0x140001000, [r_code, r_dst], source='test')
        res2 = emulate_image(img2, {'trace_writes': True})
        self.assertTrue(res2['ok'], res2)
        self.assertFalse(res2['writesTruncated'])
        self.assertEqual(res2['writes'][0]['size'], 0x2000)

    def test_ghidra_deobfuscation_preserves_partial_subgraph_on_branchind(self):
        graph = {
            'entryBlock': 'b0',
            'partial': False,
            'truncated': False,
            'blocks': [
                {
                    'id': 'b0',
                    'instructions': [
                        {'index': 0, 'ea': '0x1000', 'mnemonic': 'INT_ADD',
                         'output': {'id': 1, 'space': 'register', 'size': 8},
                         'inputs': [{'kind': 'constant', 'value': '0x10', 'size': 8}, {'kind': 'constant', 'value': '0x20', 'size': 8}]},
                        {'index': 1, 'ea': '0x1004', 'mnemonic': 'BRANCHIND',
                         'inputs': [{'id': 2, 'space': 'register', 'size': 8}]},
                    ],
                },
            ],
            'edges': [],
        }
        res = analyze_deobfuscation(graph)
        self.assertTrue(res['partial'])
        self.assertTrue(res['controlFlowIncomplete'])
        self.assertEqual(res['constants'], [])  # strict top-level contract preserved
        self.assertIn('partialSubgraphEvidence', res)
        self.assertEqual(len(res['partialSubgraphEvidence']['constants']), 1)
        self.assertEqual(res['partialSubgraphEvidence']['constants'][0]['value'], '0x30')


if __name__ == '__main__':
    unittest.main(verbosity=2)
