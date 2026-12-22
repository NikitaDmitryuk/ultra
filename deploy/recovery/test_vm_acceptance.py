import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest import mock
import vm_acceptance


class SerialUpgrade(unittest.TestCase):
    def test_legacy_upgrade_options_fail_before_any_side_effect(self):
        for release, key in (('candidate', None), (None, 'key'), ('candidate', 'key')):
            with self.subTest(release=release, key=key), tempfile.TemporaryDirectory() as temporary:
                args=mock.Mock(workspace=temporary, installer='/missing/installer',
                               upgrade_release=release, upgrade_public_key_file=key)
                with mock.patch.object(vm_acceptance, 'run') as run, mock.patch.object(vm_acceptance, 'ssh') as ssh:
                    with self.assertRaisesRegex(ValueError, 'synthetic_serial_upgrade_unsupported'):
                        vm_acceptance.execute(args)
                    run.assert_not_called()
                    ssh.assert_not_called()
                self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_run_passes_private_workspace_to_subprocess(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            with mock.patch.object(vm_acceptance.subprocess,'run',return_value=mock.Mock(returncode=0)) as run:
                vm_acceptance.run(['/fixture/ultra-install','status'],root/'status.log',cwd=root)
            self.assertEqual(run.call_args.kwargs['cwd'],root)


class GenerationReceipt(unittest.TestCase):
    def test_fixture_replaces_role_specific_bridge_identity(self):
        source=Path(vm_acceptance.__file__).read_text()
        self.assertIn("ssh_identity=topology['identity']", source)
        self.assertIn("address=topology['nodes']['bridge']", source)

    def test_payload_helpers_import_without_restore_modules_installed_in_product(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            helpers=vm_acceptance.fixture_helper_sources()
            self.assertIn('db_connection.py',helpers)
            for name,data in helpers.items():
                (root/name).write_bytes(data)
            # The product installs recovery.py, but not operator-only restore modules.
            (root/'recovery.py').write_bytes(Path(vm_acceptance.__file__).with_name('recovery.py').read_bytes())
            code='import runpy,sys;sys.path.insert(0,sys.argv[1]);v=runpy.run_path(sys.argv[1]+"/acceptance.py");assert callable(v["seed"]);import db_connection;assert db_connection.__file__==sys.argv[1]+"/db_connection.py"'
            subprocess.run([sys.executable,'-I','-c',code,str(root)],check=True,capture_output=True)

    def test_fetches_confirmed_receiver_pair_and_verifies_before_writing(self):
        topology={'synthetic_only':True,'nodes':{'us':'198.18.0.12'}}
        data={'backup':b'encrypted-state','artifact':b'encrypted-artifacts'}
        receipt={'destinations':['root@198.18.0.12'],'backup_name':'backup-123-'+('a'*32)+'.age','artifact_name':'artifact-'+('b'*64)+'.age'}
        for kind,value in data.items():receipt[kind+'_sha256']=hashlib.sha256(value).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            destination=Path(temporary)/'generation'
            with mock.patch.object(vm_acceptance,'ssh',side_effect=[data['backup'],data['artifact']]) as ssh:
                result=vm_acceptance.fetch_generation(topology,receipt,destination)
            self.assertEqual(result.read_bytes(),data['backup'])
            self.assertTrue(all(call.args[1]=='198.18.0.12' for call in ssh.call_args_list))
            self.assertEqual((destination/receipt['artifact_name']).read_bytes(),data['artifact'])
            with mock.patch.object(vm_acceptance,'ssh',side_effect=[data['backup'],b'tampered']):
                with self.assertRaisesRegex(ValueError,'ciphertext_mismatch'):
                    vm_acceptance.fetch_generation(topology,receipt,Path(temporary)/'invalid')
            self.assertFalse((Path(temporary)/'invalid').exists())
            with mock.patch.object(vm_acceptance,'ssh') as ssh:
                with self.assertRaisesRegex(ValueError,'confirmed_independent'):
                    vm_acceptance.fetch_generation(topology,{**receipt,'destinations':['root@198.18.0.11']},destination)
                ssh.assert_not_called()

class SyntheticFencing(unittest.TestCase):
    def test_stale_recorded_pid_does_not_hide_running_owned_disk(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); disk=root/'topology/bridge/disk.qcow2'; proc=root/'proc'
            for pid,name in ((3454,'bridge'),(3480,'nl')):
                directory=proc/str(pid);directory.mkdir(parents=True)
                (directory/'stat').write_text(str(pid)+' (qemu-system-x86) S 0')
                (directory/'cmdline').write_bytes(b'qemu-system-x86_64\0-drive\0file='+str(root/'topology'/name/'disk.qcow2').encode()+b',if=virtio,format=qcow2\0')
            self.assertEqual(vm_acceptance.owned_vm_pids(disk,proc),[3454])
            # A similar prefix must never match the owned disk.
            self.assertEqual(vm_acceptance.owned_vm_pids(Path(str(disk)+'.other'),proc),[])

    def test_pidfd_identity_rechecked_before_signal(self):
        with mock.patch.object(vm_acceptance,'owned_vm_pids',side_effect=[[3454],[]]), mock.patch.object(vm_acceptance.os,'pidfd_open',return_value=99), mock.patch.object(vm_acceptance.os,'close') as close, mock.patch.object(vm_acceptance.signal,'pidfd_send_signal') as send:
            with self.assertRaisesRegex(ValueError,'ownership_changed'):
                vm_acceptance.fence_owned_vm(Path('/fixture/bridge/disk.qcow2'))
            send.assert_not_called();close.assert_called_once_with(99)
