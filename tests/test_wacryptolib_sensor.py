# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import os
import random
import sys
import time
from unittest import mock
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from datetime import timedelta

import pytest
from freezegun import freeze_time

from _test_mockups import FakeTestCryptainerStorage, random_bool, oneshot_command_line, get_longrun_command_line
from test_wacryptolib_cryptainer import SIMPLE_CRYPTOCONF
from wacryptolib.cryptainer import CryptainerStorage, CryptainerEncryptionPipeline, DUMMY_KEYSTORE_POOL
from wacryptolib.scaffolding import check_sensor_state_machine
from wacryptolib.sensor import (
    TarfileRecordAggregator,
    JsonDataAggregator,
    PeriodicValuePoller,
    SensorManager,
    PeriodicSubprocessStreamRecorder,
)
from wacryptolib.sensor import TimeLimitedAggregatorMixin
from wacryptolib.utilities import load_from_json_bytes, TaskRunnerStateMachineBase, get_utc_now_date


def test_time_limited_aggregator_mixin():
    for max_duration_s in (0.5, 20, 1000000):
        delta_seconds = max_duration_s / 3

        with freeze_time() as frozen_datetime:
            obj = TimeLimitedAggregatorMixin(max_duration_s=max_duration_s)
            assert obj._current_start_time is None

            obj._notify_aggregation_operation()
            assert obj._current_start_time

            start_time_copy = obj._current_start_time

            frozen_datetime.tick(delta=timedelta(seconds=delta_seconds))
            obj._notify_aggregation_operation()
            assert obj._current_start_time == start_time_copy

            frozen_datetime.tick(delta=timedelta(seconds=delta_seconds))
            obj._notify_aggregation_operation()
            assert obj._current_start_time == start_time_copy

            frozen_datetime.tick(delta=timedelta(seconds=1.3 * delta_seconds))
            obj._notify_aggregation_operation()
            assert obj._current_start_time > start_time_copy  # Renewed

            obj._flush_aggregated_data()
            assert obj._current_start_time is None


def test_tarfile_aggregator(tmp_path):
    offload_payload_ciphertext = random_bool()
    cryptainer_storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )

    tarfile_aggregator = TarfileRecordAggregator(cryptainer_storage=cryptainer_storage, max_duration_s=10)
    assert tarfile_aggregator.get_record_count() == 0
    assert not tarfile_aggregator._current_start_time
    assert cryptainer_storage.get_cryptainer_count() == 0

    with freeze_time() as frozen_datetime:
        tarfile_aggregator.finalize_tarfile()
        cryptainer_storage.wait_for_idle_state()
        assert tarfile_aggregator.get_record_count() == 0
        assert not tarfile_aggregator._current_start_time
        assert cryptainer_storage.get_cryptainer_count() == 0

        data1 = "hêllö".encode("utf8")
        tarfile_aggregator.add_record(
            sensor_name="smartphone_front_camera",
            from_datetime=datetime(year=2014, month=1, day=2, hour=22, minute=11, second=55, tzinfo=timezone.utc),
            to_datetime=datetime(year=2015, month=2, day=3, tzinfo=timezone.utc),
            extension=".txt",
            payload=data1,
        )
        assert tarfile_aggregator.get_record_count() == 1
        assert tarfile_aggregator._current_start_time

        data2 = b"123xyz"
        tarfile_aggregator.add_record(
            sensor_name="smartphone_recorder",
            from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
            to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
            extension=".mp3",
            payload=data2,
        )
        assert tarfile_aggregator.get_record_count() == 2

        frozen_datetime.tick(delta=timedelta(seconds=1))

        tarfile_aggregator.finalize_tarfile()
        cryptainer_storage.wait_for_idle_state()
        assert cryptainer_storage.get_cryptainer_count() == 1
        tarfile_bytestring, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(
            cryptainer_name_or_idx=-1
        )
        tar_file = TarfileRecordAggregator.read_tarfile_from_bytestring(tarfile_bytestring)
        assert tarfile_aggregator.get_record_count() == 0
        assert not tarfile_aggregator._current_start_time

        filenames = sorted(tar_file.getnames())
        assert filenames == [
            "20140102_221155_to_20150203_000000_smartphone_front_camera.txt",
            "20171011_000000_to_20171201_000000_smartphone_recorder.mp3",
        ]
        assert tar_file.extractfile(filenames[0]).read() == data1
        assert tar_file.extractfile(filenames[1]).read() == data2

        for i in range(2):
            frozen_datetime.tick(delta=timedelta(seconds=1))
            tarfile_aggregator.finalize_tarfile()
            cryptainer_storage.wait_for_idle_state()
            assert tarfile_aggregator.get_record_count() == 0
            assert not tarfile_aggregator._current_start_time
            assert cryptainer_storage.get_cryptainer_count() == 1  # Unchanged

        data3 = b""
        tarfile_aggregator.add_record(
            sensor_name="abc",
            from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
            to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
            extension=".avi",
            payload=data3,
        )
        assert tarfile_aggregator.get_record_count() == 1
        assert tarfile_aggregator._current_start_time

        frozen_datetime.tick(delta=timedelta(seconds=1))
        tarfile_aggregator.finalize_tarfile()
        cryptainer_storage.wait_for_idle_state()
        assert cryptainer_storage.get_cryptainer_count() == 2
        tarfile_bytestring, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(
            cryptainer_name_or_idx=-1
        )
        tar_file = TarfileRecordAggregator.read_tarfile_from_bytestring(tarfile_bytestring)
        assert tarfile_aggregator.get_record_count() == 0
        assert not tarfile_aggregator._current_start_time

        filenames = sorted(tar_file.getnames())
        assert filenames == ["20171011_000000_to_20171201_000000_abc.avi"]
        assert tar_file.extractfile(filenames[0]).read() == b""

        for i in range(2):
            frozen_datetime.tick(delta=timedelta(seconds=1))
            tarfile_aggregator.finalize_tarfile()
            cryptainer_storage.wait_for_idle_state()
            assert tarfile_aggregator.get_record_count() == 0
            assert not tarfile_aggregator._current_start_time
            assert cryptainer_storage.get_cryptainer_count() == 2  # Unchanged

        # We test time-limited aggregation
        simple_add_record = lambda: tarfile_aggregator.add_record(
            sensor_name="somedata",
            from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
            to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
            extension=".dat",
            payload=b"hiiii",
        )
        simple_add_record()
        assert tarfile_aggregator.get_record_count() == 1
        assert tarfile_aggregator._current_start_time
        current_start_time_saved = tarfile_aggregator._current_start_time

        frozen_datetime.tick(delta=timedelta(seconds=9))
        assert get_utc_now_date() - tarfile_aggregator._current_start_time == timedelta(seconds=9)

        simple_add_record()
        assert tarfile_aggregator.get_record_count() == 2
        assert tarfile_aggregator._current_start_time == current_start_time_saved

        frozen_datetime.tick(delta=timedelta(seconds=2))

        simple_add_record()
        assert tarfile_aggregator.get_record_count() == 1
        assert tarfile_aggregator._current_start_time
        assert tarfile_aggregator._current_start_time != current_start_time_saved  # AUTO FLUSH occurred
        cryptainer_storage.wait_for_idle_state()

        assert cryptainer_storage.get_cryptainer_count() == 3

        tarfile_aggregator.finalize_tarfile()  # CLEANUP
        cryptainer_storage.wait_for_idle_state()

        assert cryptainer_storage.get_cryptainer_count() == 4

        # We tests conflicts between identifical tar record names
        for i in range(3):  # Three times the same file name!
            tarfile_aggregator.add_record(
                sensor_name="smartphone_recorder",
                from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
                to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
                extension=".mp3",
                payload=bytes([i] * 500),
            )

        frozen_datetime.tick(delta=timedelta(seconds=1))
        tarfile_aggregator.finalize_tarfile()
        cryptainer_storage.wait_for_idle_state()
        assert cryptainer_storage.get_cryptainer_count() == 5
        tarfile_bytestring, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(
            cryptainer_name_or_idx=-1
        )
        tar_file = TarfileRecordAggregator.read_tarfile_from_bytestring(tarfile_bytestring)
        assert len(tar_file.getmembers()) == 3
        assert len(tar_file.getnames()) == 3
        # The LAST record has priority over others with the same name
        assert tar_file.extractfile(tar_file.getnames()[0]).read() == bytes([2] * 500)


def test_json_aggregator(tmp_path):
    offload_payload_ciphertext = random_bool()
    cryptainer_storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )

    tarfile_aggregator = TarfileRecordAggregator(cryptainer_storage=cryptainer_storage, max_duration_s=100)

    assert tarfile_aggregator.get_record_count() == 0

    json_aggregator = JsonDataAggregator(
        max_duration_s=2, tarfile_aggregator=tarfile_aggregator, sensor_name="some_sensors"
    )
    assert json_aggregator.get_data_count() == 0
    assert json_aggregator.sensor_name == "some_sensors"

    json_aggregator.flush_dataset()  # Does nothing
    assert tarfile_aggregator.get_record_count() == 0
    assert json_aggregator.get_data_count() == 0
    assert not json_aggregator._current_start_time

    with freeze_time() as frozen_datetime:
        json_aggregator.add_data(dict(pulse=42))
        json_aggregator.add_data(dict(timing=True))

        assert tarfile_aggregator.get_record_count() == 0
        assert json_aggregator.get_data_count() == 2
        assert json_aggregator._current_start_time

        frozen_datetime.tick(delta=timedelta(seconds=1))

        json_aggregator.add_data(dict(abc=2.2))

        assert tarfile_aggregator.get_record_count() == 0
        assert json_aggregator.get_data_count() == 3

        frozen_datetime.tick(delta=timedelta(seconds=1))

        json_aggregator.add_data(dict(x="abc"))

        assert tarfile_aggregator.get_record_count() == 1  # Single json file
        assert json_aggregator.get_data_count() == 1
        assert json_aggregator._current_start_time

        json_aggregator.flush_dataset()
        assert not json_aggregator._current_start_time

        assert tarfile_aggregator.get_record_count() == 2  # 2 json files
        assert json_aggregator.get_data_count() == 0

        frozen_datetime.tick(delta=timedelta(seconds=10))

        json_aggregator.flush_dataset()

        # Unchanged
        assert tarfile_aggregator.get_record_count() == 2
        assert json_aggregator.get_data_count() == 0

        tarfile_aggregator.finalize_tarfile()
        cryptainer_storage.wait_for_idle_state()
        assert cryptainer_storage.get_cryptainer_count() == 1
        tarfile_bytestring, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(
            cryptainer_name_or_idx=-1
        )
        tar_file = TarfileRecordAggregator.read_tarfile_from_bytestring(tarfile_bytestring)
        assert tarfile_aggregator.get_record_count() == 0

        filenames = sorted(tar_file.getnames())
        assert len(filenames) == 2

        for filename in filenames:
            assert "some_sensors" in filename
            assert filename.endswith(".json")

        data = tar_file.extractfile(filenames[0]).read()
        # RELAXED format uses plain numbers instead of $numberInt/$numberDouble
        assert data == b'[{"pulse": 42}, {"timing": true}, {"abc": 2.2}]'

        data = tar_file.extractfile(filenames[1]).read()
        assert data == b'[{"x": "abc"}]'

        tarfile_aggregator.finalize_tarfile()
        cryptainer_storage.wait_for_idle_state()
        assert cryptainer_storage.get_cryptainer_count() == 1  # Unchanged
        assert not json_aggregator._current_start_time


def test_aggregators_thread_safety(tmp_path):
    offload_payload_ciphertext = random_bool()
    cryptainer_storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )

    tarfile_aggregator = TarfileRecordAggregator(cryptainer_storage=cryptainer_storage, max_duration_s=100)
    json_aggregator = JsonDataAggregator(
        max_duration_s=1, tarfile_aggregator=tarfile_aggregator, sensor_name="some_sensors"
    )

    misc_futures = []

    record_data = "hêllo".encode("utf8")

    with ThreadPoolExecutor(max_workers=30) as executor:
        for burst in range(10):
            for idx in range(100):
                misc_futures.append(executor.submit(json_aggregator.add_data, dict(res=idx)))
                misc_futures.append(executor.submit(json_aggregator.flush_dataset))
                misc_futures.append(
                    executor.submit(
                        tarfile_aggregator.add_record,
                        sensor_name="some_recorder_%s_%s" % (burst, idx),
                        from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
                        to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
                        extension=".txt",
                        payload=record_data,
                    )
                )
                misc_futures.append(executor.submit(tarfile_aggregator.finalize_tarfile))
            time.sleep(0.2)

    json_aggregator.flush_dataset()
    tarfile_aggregator.finalize_tarfile()
    cryptainer_storage.wait_for_idle_state()

    misc_results = set(future.result() for future in misc_futures)
    assert misc_results == set([None])  # No results expected from any of these methods

    cryptainer_names = cryptainer_storage.list_cryptainer_names(as_sorted_list=True)

    tarfiles_bytes_list = []
    for cryptainer_name in cryptainer_names:
        tarfiles_bytes, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(cryptainer_name)
        tarfiles_bytes_list.append(tarfiles_bytes)

    tarfiles = [
        TarfileRecordAggregator.read_tarfile_from_bytestring(bytestring)
        for bytestring in tarfiles_bytes_list
        if bytestring
    ]

    tarfiles_count = len(tarfiles)
    print("Tarfiles count:", tarfiles_count)

    total_idx = 0
    txt_count = 0

    for tarfile in tarfiles:
        print("NEW TARFILE")
        members = tarfile.getmembers()
        for member in members:
            print(">>>>", member.name)
            ext = os.path.splitext(member.name)[1]
            record_bytes = tarfile.extractfile(member).read()
            if ext == ".json":
                data_array = load_from_json_bytes(record_bytes)
                total_idx += sum(data["res"] for data in data_array)
            elif ext == ".txt":
                assert record_bytes == record_data
                txt_count += 1
            else:
                raise RuntimeError(ext)

    assert txt_count == 1000
    assert total_idx == 1000 * 99 / 2 == 49500  # Sum of idx sequences


def test_periodic_value_poller(tmp_path):
    offload_payload_ciphertext = random_bool()
    cryptainer_storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )

    tarfile_aggregator = TarfileRecordAggregator(cryptainer_storage=cryptainer_storage, max_duration_s=100)

    assert tarfile_aggregator.get_record_count() == 0

    json_aggregator = JsonDataAggregator(
        max_duration_s=100, tarfile_aggregator=tarfile_aggregator, sensor_name="some_sensors"
    )

    def task_func():
        return dict(time=int(time.time()), type="current time")

    poller = PeriodicValuePoller(interval_s=0.1, task_func=task_func, json_aggregator=json_aggregator)

    check_sensor_state_machine(poller, run_duration=0.45)

    # We have variations due to machine load (but data was fetched immediately on start)
    assert 5 <= json_aggregator.get_data_count() <= 6
    data_sets = json_aggregator._current_dataset
    assert all(rec["type"] == "current time" for rec in data_sets), data_sets

    json_aggregator.flush_dataset()  # From here one, everything is just standard
    assert json_aggregator.get_data_count() == 0

    # CASE OF SLOW FETCHER #

    def task_func_slow():
        time.sleep(0.2)
        return dict(time=int(time.time()), type="current time 2")

    poller = PeriodicValuePoller(interval_s=0.05, task_func=task_func_slow, json_aggregator=json_aggregator)
    poller.start()
    time.sleep(0.3)
    poller.stop()
    poller.join()

    assert json_aggregator.get_data_count() == 2  # Second fetching could complete
    data_sets = json_aggregator._current_dataset
    assert all(rec["type"] == "current time 2" for rec in data_sets), data_sets

    json_aggregator.flush_dataset()  # From here one, everything is just standard
    assert json_aggregator.get_data_count() == 0

    # CASE OF BROKEN TASK #

    broken_iterations = 0

    def task_func_broken():
        nonlocal broken_iterations
        broken_iterations += 1
        ABCDE

    poller = PeriodicValuePoller(interval_s=0.05, task_func=task_func_broken, json_aggregator=json_aggregator)

    check_sensor_state_machine(poller, run_duration=0.5)
    assert broken_iterations > 5


class TestStreamRecorderForTesting(PeriodicSubprocessStreamRecorder):
    sensor_name = "test_sensor"
    record_extension = ".testext"

    subprocess_data_chunk_size = 100

    def __init__(
        self,
        executable_command_line,
        transmit_post_stop_data=False,
        skip_quit_operation=False,
        skip_kill_operation=False,
        **kwargs
    ):
        self._executable_command_line = executable_command_line
        self._transmit_post_stop_data = transmit_post_stop_data
        self._skip_quit_operation = skip_quit_operation
        self._skip_kill_operation = skip_kill_operation
        super().__init__(**kwargs)

    def _build_subprocess_command_line(self):
        return self._executable_command_line

    def _do_stop_recording(self):
        super()._do_stop_recording()
        if self._transmit_post_stop_data:
            return "post-stop-data__" * 3
        return None

    def _handle_post_stop_data(self, payload, from_datetime, to_datetime):
        print("POST STOP DATA RECEIVED IN TEST IS", payload, from_datetime, to_datetime)

    def _quit_subprocess(self, subprocess):
        if not self._skip_quit_operation:
            super()._quit_subprocess(subprocess)

    def _kill_subprocess(self, subprocess):
        if not self._skip_kill_operation:
            super()._kill_subprocess(subprocess)


class TestStreamRecorderForTestingWithCustomEncryptionStream(TestStreamRecorderForTesting):
    class TestCryptainerEncryptionPipelineWithFinalizationNotification(CryptainerEncryptionPipeline):
        def __init__(self, *args, finalization_callback=None, **kwargs):
            super().__init__(*args, **kwargs)
            assert finalization_callback is not None
            self._finalization_callback = finalization_callback

        def finalize_cryptainer(self):
            self._finalization_callback()
            return super().finalize_cryptainer()

    def __init__(self, *args, finalization_callback, **kwargs):
        super().__init__(*args, **kwargs)
        self._finalization_callback = finalization_callback

    def _get_cryptainer_encryption_stream_creation_kwargs(self) -> dict:
        return dict(
            cryptainer_encryption_stream_class=self.__class__.TestCryptainerEncryptionPipelineWithFinalizationNotification,
            cryptainer_encryption_stream_extra_kwargs=dict(finalization_callback=self._finalization_callback),
        )


def _check_stream_recorder_cryptainer_name(cryptainer_name):
    assert "test_sensor" in str(cryptainer_name)
    assert str(cryptainer_name).endswith(".testext.crypt.json")


def _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=False):
    from test_wacryptolib_cryptainer import SIMPLE_CRYPTOCONF, SIMPLE_CRYPTOCONF_NO_SIGNING

    cryptoconf = SIMPLE_CRYPTOCONF_NO_SIGNING if skip_signing else SIMPLE_CRYPTOCONF
    offload_payload_ciphertext = random_bool()

    cryptainer_storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,   # We need a REAL CrytpainerStorage to handle Pipelining!
        default_cryptoconf=cryptoconf, cryptainer_dir=tmp_path, offload_payload_ciphertext=offload_payload_ciphertext
    )
    return cryptainer_storage


@pytest.mark.parametrize("transmit_post_stop_data", [True, False])
def test_periodic_subprocess_stream_recorder_simple_cases(tmp_path, transmit_post_stop_data):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path)

    def _purge_cryptainer_storage(cryptainer_storage, _cryptainer_names):
        for cryptainer_name in _cryptainer_names:
            cryptainer_storage.delete_cryptainer(cryptainer_name)
        assert not cryptainer_storage.list_cryptainer_names()

    recorder = TestStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("simple_cases"),
        transmit_post_stop_data=transmit_post_stop_data,
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    print("BEFORE SLEEP")
    time.sleep(7)  # Beware of python launch time...
    print("AFTER SLEEP")
    recorder.stop()
    recorder.join()
    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert len(cryptainer_names) == 2  # Last recording was aborted early though
    _check_stream_recorder_cryptainer_name(cryptainer_names[0])



def test_periodic_subprocess_stream_recorder_into_flightbox_files(tmp_path):
    from wacryptolib.cryptainer import read_flightbox_file
    from wacryptolib.keystore import InMemoryKeystorePool

    cryptainer_storage = CryptainerStorage(  # Streams whatever its offloading setting
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        keystore_pool=InMemoryKeystorePool(),
        cryptainer_file_format="flightbox",
        offload_payload_ciphertext=random_bool(),
    )
    recorder = TestStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("simple_cases"),
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    time.sleep(7)  # Beware of python launch time...
    recorder.stop()
    recorder.join()

    cryptainer_names = cryptainer_storage.list_cryptainer_names(as_sorted_list=True)
    assert len(cryptainer_names) == 2
    assert all(str(name).endswith(".testext.flightbox") for name in cryptainer_names)
    assert sorted(path.name for path in tmp_path.iterdir()) == sorted(str(name) for name in cryptainer_names)
    for cryptainer_name in cryptainer_names:
        assert read_flightbox_file(tmp_path / cryptainer_name).findings == []
        result, operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(cryptainer_name)
        assert result  # The data output by the subprocess
        assert not operation_report.has_errors()


def test_periodic_subprocess_stream_recorder_broken_executable(tmp_path):
    # Signing was too slow and broke the "2 cryptainers only" rule
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = TestStreamRecorderForTesting(
        executable_command_line=["ABCDE"], interval_s=5, cryptainer_storage=cryptainer_storage  # WRONG executable
    )
    recorder.start()
    time.sleep(6)
    recorder.stop()
    recorder.join()
    # Nothing was recorded: the encryption streams are aborted and their savegames deleted, instead of giving empty
    # cryptainers
    assert cryptainer_storage.list_cryptainer_names(finished=None) == []
    assert list(tmp_path.rglob("*.payload*")) == []


def test_periodic_subprocess_stream_recorder_doesnt_log_command_arguments(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = TestStreamRecorderForTesting(
        executable_command_line=["ABCDE", "rtsp://admin:secretpwd@camera/stream"],  # WRONG executable
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        recorder.start()
        recorder.stop()
        recorder.join()
    log_calls = str(logger_mock.mock_calls)
    assert "'ABCDE', 1)" in log_calls
    assert "secretpwd" not in log_calls


def test_periodic_subprocess_stream_recorder_masks_credentials_in_stderr(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = TestStreamRecorderForTesting(
        executable_command_line=[
            sys.executable,
            "-c",
            "import sys; print(\"Input #0, rtsp, from 'rtsp://admin:secretpwd@camera/stream':\", file=sys.stderr)",
        ],
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        recorder.start()
        for _ in range(100):  # Beware of python launch time, on slow systems
            if "rtsp://" in str(logger_mock.mock_calls):
                break
            time.sleep(0.1)
        recorder.stop()
        recorder.join()
    log_calls = str(logger_mock.mock_calls)
    assert "rtsp://***@camera/stream" in log_calls
    assert "secret" not in log_calls and "pwd@" not in log_calls


def test_periodic_subprocess_stream_recorder_doesnt_log_command_line_on_termination_timeout(tmp_path):
    import subprocess
    import traceback

    command_line = ["ffmpeg", "-i", "rtsp://admin:secretpwd@camera/stream"]
    recorder = TestStreamRecorderForTesting(
        executable_command_line=command_line,
        interval_s=5,
        cryptainer_storage=_build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True),
    )
    recorder._subprocess = mock.Mock()
    recorder._subprocess.poll.return_value = None
    recorder._subprocess.wait.side_effect = subprocess.TimeoutExpired(command_line, 10)

    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        with pytest.raises(RuntimeError) as exc_info:
            recorder._do_stop_recording()
    assert "secretpwd" not in str(logger_mock.mock_calls)
    assert exc_info.value.__context__ is None
    assert "secretpwd" not in "".join(traceback.format_exception(exc_info.value))

    # A failing force-termination must not get the TimeoutExpired chained either
    recorder._subprocess = mock.Mock()
    recorder._subprocess.poll.return_value = None
    recorder._subprocess.wait.side_effect = subprocess.TimeoutExpired(command_line, 10)
    recorder._kill_subprocess = mock.Mock(side_effect=PermissionError("Operation not permitted"))
    with pytest.raises(PermissionError) as exc_info:
        recorder._do_stop_recording()
    assert exc_info.value.__context__ is None
    assert "secretpwd" not in "".join(traceback.format_exception(exc_info.value))


def test_periodic_subprocess_stream_recorder_autoexiting_executable(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path)

    recorder = TestStreamRecorderForTesting(
        executable_command_line=oneshot_command_line,  # This program quits immediately
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    time.sleep(6)
    recorder.stop()  # Retcode will already have been set
    recorder.join()  # Necessary for files to be output to disk
    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert len(cryptainer_names) == 2  # Cryptainers contain only the initially output data
    _check_stream_recorder_cryptainer_name(cryptainer_names[0])


def test_periodic_subprocess_stream_recorder_non_quittable_executable(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path)

    recorder = TestStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("non_quittable_executable"),
        skip_quit_operation=True,
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    time.sleep(12)  # Beware of python launch time...
    recorder.stop()
    recorder.join()
    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert len(cryptainer_names) == 2  # Waiting for sigquit effect prevented more than that
    _check_stream_recorder_cryptainer_name(cryptainer_names[0])


def test_periodic_subprocess_stream_recorder_non_killable_executable(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path)

    recorder = TestStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("non_killable_executable"),
        skip_quit_operation=True,
        skip_kill_operation=True,
        interval_s=5,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    subprocess = recorder._subprocess
    try:
        sleep_time = random.choice([1, 8, 20])  # Wake up before or after the 5s interval above
        print("##################### SLEEPING FOR %ss ##############" % sleep_time)
        time.sleep(sleep_time)  # Might already have auto-stopped, or not
        print("##################### STOPPING SENSOR ##############")
        # Same exception whether sensor is already auto-stopped, or we fail at stopping him (because unkillable)
        with pytest.raises(RuntimeError):
            recorder.stop()  # Will wait for still in-process stop+start anyway...
            # SensorManager would swallow this unexpected stop() failure so it's OK
        assert not recorder._subprocess
        print("##################### JOINING SENSOR ##############")
        recorder.join()  # Will give up since stdout stream never ends...
        print("##################### CHECKUP STUFFS ##############")
        stdout_thread = recorder._previous_stdio_threads[0]
        assert stdout_thread.is_alive()
        cryptainer_names = cryptainer_storage.list_cryptainer_names()
        assert len(cryptainer_names) == 0  # Not ready yet
        print("##################### FORCE-KILLING SENSOR ##############")
        subprocess.kill()
        print("##################### REJOINING SENSOR ##############")
        recorder.join()  # Will join all stdout/stderr threads for good
        print("##################### JOINING SENSOR DONE ##############")
        assert not stdout_thread.is_alive()  # Join() was a success now
        cryptainer_names = cryptainer_storage.list_cryptainer_names()
        assert len(cryptainer_names) == 1  # First record was at last finished
        _check_stream_recorder_cryptainer_name(cryptainer_names[0])
    finally:
        if subprocess.poll() is None:
            subprocess.kill()  # Kill abnormally remaining subprocess, even if it'd end soon


def test_periodic_subprocess_stream_recorder_with_custom_encryption_stream(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path)

    finalization_result_holder = []

    def finalization_callback():
        finalization_result_holder.append("FINALIZED")

    recorder = TestStreamRecorderForTestingWithCustomEncryptionStream(
        finalization_callback=finalization_callback,
        executable_command_line=get_longrun_command_line("custom_encryption_stream"),
        interval_s=6,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    print("BEFORE SLEEP")
    time.sleep(1)
    print("AFTER SLEEP")
    recorder.stop()
    recorder.join()

    assert finalization_result_holder == ["FINALIZED"]

    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert len(cryptainer_names) == 1  # Only one was recorded
    _check_stream_recorder_cryptainer_name(cryptainer_names[0])


class _RestartingStreamRecorderForTesting(TestStreamRecorderForTesting):
    subprocess_restart_on_exit = True


class _SlowRestartingStreamRecorderForTesting(TestStreamRecorderForTesting):
    subprocess_restart_on_exit = True
    subprocess_restart_delay_s = 5


class _StallWatchingStreamRecorderForTesting(TestStreamRecorderForTesting):
    subprocess_stdout_timeout_s = 1.5
    subprocess_stall_kill_delay_s = 1


_stalling_command_line = [
    sys.executable,
    "-u",
    "-c",
    "import time; print('Some data before a stall'); time.sleep(120)",
]


def test_periodic_subprocess_stream_recorder_restarts_exited_subprocess(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = _RestartingStreamRecorderForTesting(
        executable_command_line=oneshot_command_line,  # Quits immediately, like ffmpeg on a camera disconnection
        interval_s=60,  # No periodic restart during this test
        cryptainer_storage=cryptainer_storage,
    )
    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        recorder.start()
        time.sleep(3.5)  # Launches at ~0s, ~1s, ~2s and ~3s, since the subprocess outputs data before quitting
        recorder.stop()
        recorder.join()
    assert "relaunching it in" in str(logger_mock.mock_calls)
    assert recorder._next_restart_delay_s == 2  # Delay was reset after each subprocess having output data

    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert 3 <= len(cryptainer_names) <= 4, cryptainer_names  # Each relaunch got its own cryptainer
    for cryptainer_name in cryptainer_names:
        _check_stream_recorder_cryptainer_name(cryptainer_name)
        payload, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(cryptainer_name)
        assert payload.strip() == b"This is some test data output and then I quit immediately!"
    assert not any(thread.is_alive() for thread in recorder._previous_stdio_threads)


def test_periodic_subprocess_stream_recorder_restarts_failing_subprocess_with_backoff(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = _RestartingStreamRecorderForTesting(
        executable_command_line=[sys.executable, "-c", "import sys; sys.exit(1)"],  # Like an unreachable camera
        interval_s=60,
        cryptainer_storage=cryptainer_storage,
    )
    recorder.start()
    time.sleep(4.5)  # Launches at ~0s, ~1s (after 1s delay) and ~3s (after 2s delay)
    recorder.stop()
    recorder.join()
    assert recorder._next_restart_delay_s in (4, 8)  # Delay doubled at each exit without output

    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert len(cryptainer_names) == 3, cryptainer_names
    for cryptainer_name in cryptainer_names:
        payload, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(cryptainer_name)
        assert payload == b""

    # A new start() resets the restart delay
    recorder.start()
    assert recorder._next_restart_delay_s == 1
    recorder.stop()
    recorder.join()


def test_periodic_subprocess_stream_recorder_doesnt_restart_stopped_subprocess(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = _SlowRestartingStreamRecorderForTesting(
        executable_command_line=oneshot_command_line, interval_s=60, cryptainer_storage=cryptainer_storage
    )
    recorder.start()
    time.sleep(2)  # Subprocess has exited, its relaunch is pending
    recorder.stop()  # Cancels the pending relaunch
    recorder.join()
    assert not any(thread.is_alive() for thread in recorder._previous_stdio_threads)
    time.sleep(4)
    assert recorder._subprocess is None
    assert len(cryptainer_storage.list_cryptainer_names()) == 1

    # A long-running subprocess, normally stopped, isn't relaunched either
    recorder = _RestartingStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("no_restart_on_stop"),
        interval_s=60,
        cryptainer_storage=cryptainer_storage,
    )
    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        recorder.start()
        time.sleep(1)
        recorder.stop()
        recorder.join()
        time.sleep(1.5)
    assert "relaunching it in" not in str(logger_mock.mock_calls)
    assert recorder._subprocess is None


@pytest.mark.parametrize("skip_quit_operation", [False, True])
def test_periodic_subprocess_stream_recorder_terminates_stalled_subprocess(tmp_path, skip_quit_operation):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = _StallWatchingStreamRecorderForTesting(
        executable_command_line=_stalling_command_line,
        skip_quit_operation=skip_quit_operation,  # Then the stalled subprocess must get killed
        interval_s=60,
        cryptainer_storage=cryptainer_storage,
    )
    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        recorder.start()
        subprocess = recorder._subprocess
        try:
            # Wait for the supervisor thread to log the exit, not just for the exit: it only notices
            # it within its 0.5s wait() polling, and stopping the sensor before that makes it return silently
            for _ in range(100):  # Beware of python launch time, on slow systems
                if "waiting for next periodic restart" in str(logger_mock.mock_calls):
                    break
                time.sleep(0.1)
            assert subprocess.poll() is not None  # Stalled subprocess was terminated
            assert recorder.is_running  # But the sensor itself keeps going
            recorder.stop()
            recorder.join()
        finally:
            if subprocess.poll() is None:
                subprocess.kill()
    log_calls = str(logger_mock.mock_calls)
    assert "terminating it as stalled" in log_calls
    assert ("Force-terminating stalled" in log_calls) == skip_quit_operation
    assert "waiting for next periodic restart" in log_calls  # Not relaunched, since restart_on_exit is off

    (cryptainer_name,) = cryptainer_storage.list_cryptainer_names()
    payload, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(cryptainer_name)
    assert payload.strip() == b"Some data before a stall"  # Data output before the stall was kept


def test_periodic_subprocess_stream_recorder_doesnt_terminate_active_subprocess(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)

    recorder = _StallWatchingStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("active_subprocess"),  # Outputs data every 0.33s
        interval_s=60,
        cryptainer_storage=cryptainer_storage,
    )
    with mock.patch("wacryptolib.sensor.logger") as logger_mock:
        recorder.start()
        subprocess = recorder._subprocess
        time.sleep(4)
        assert subprocess.poll() is None  # Still running, since stdout activity is seen before chunks are full
        recorder.stop()
        recorder.join()
    assert "stalled" not in str(logger_mock.mock_calls)


class _UppercaseTarfileRecordAggregator(TarfileRecordAggregator):
    tarfile_extension = ".TAR"


def test_tarfile_aggregator_lowercases_extensions(tmp_path):
    cryptainer_storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path, offload_payload_ciphertext=random_bool()
    )
    tarfile_aggregator = _UppercaseTarfileRecordAggregator(cryptainer_storage=cryptainer_storage, max_duration_s=10)

    tarfile_aggregator.add_record(
        sensor_name="GPS",
        from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
        to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
        extension=".JSON",
        payload=b"{}",
    )
    tarfile_aggregator.finalize_tarfile()
    cryptainer_storage.wait_for_idle_state()

    (cryptainer_name,) = cryptainer_storage.list_cryptainer_names()
    assert str(cryptainer_name) == str(cryptainer_name).lower()
    assert "_cryptainer.tar." in str(cryptainer_name)  # The fake storage adds a counter to names

    tarfile_bytestring, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(
        cryptainer_name_or_idx=-1
    )
    tar_file = TarfileRecordAggregator.read_tarfile_from_bytestring(tarfile_bytestring)
    assert tar_file.getnames() == ["20171011_000000_to_20171201_000000_GPS.json"]  # Sensor name kept as given


class _UppercaseStreamRecorderForTesting(TestStreamRecorderForTesting):
    sensor_name = "FrontCam"
    record_extension = ".MP4"


def test_periodic_subprocess_stream_recorder_lowercases_extensions(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)
    recorder = _UppercaseStreamRecorderForTesting(
        executable_command_line=oneshot_command_line, interval_s=5, cryptainer_storage=cryptainer_storage
    )
    assert recorder.sensor_name == "FrontCam"

    recorder._current_start_time = datetime(year=2017, month=10, day=11, tzinfo=timezone.utc)
    cryptainer_encryption_stream = recorder._build_cryptainer_encryption_stream()
    cryptainer_encryption_stream.encrypt_chunk(b"some video data")
    cryptainer_encryption_stream.finalize_cryptainer()

    assert [str(name) for name in cryptainer_storage.list_cryptainer_names()] == [
        "20171011_000000_FrontCam_cryptainer.mp4.crypt.json"  # Sensor name kept as configured
    ]



def test_tarfile_aggregator_creates_nfc_names(tmp_path):
    cryptainer_storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path, offload_payload_ciphertext=random_bool()
    )
    tarfile_aggregator = TarfileRecordAggregator(cryptainer_storage=cryptainer_storage, max_duration_s=10)

    nfd_sensor_name = "Came\u0301ra"  # "Camera" with an acute accent, in NFD
    tarfile_aggregator.add_record(
        sensor_name=nfd_sensor_name,
        from_datetime=datetime(year=2017, month=10, day=11, tzinfo=timezone.utc),
        to_datetime=datetime(year=2017, month=12, day=1, tzinfo=timezone.utc),
        extension=".ME\u0301TA",  # Lowercased, then converted to NFC
        payload=b"{}",
    )
    expected_member_name = "20171011_000000_to_20171201_000000_Cam\xe9ra.m\xe9ta"  # Letter case of sensor kept
    assert list(tarfile_aggregator._current_metadata["members"]) == [expected_member_name]  # Cryptainer metadata
    tarfile_aggregator.finalize_tarfile()
    cryptainer_storage.wait_for_idle_state()

    tarfile_bytestring, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(
        cryptainer_name_or_idx=-1
    )
    tar_file = TarfileRecordAggregator.read_tarfile_from_bytestring(tarfile_bytestring)
    assert tar_file.getnames() == [expected_member_name]


class _NfdStreamRecorderForTesting(TestStreamRecorderForTesting):
    sensor_name = "Came\u0301ra"  # In NFD
    record_extension = ".MP4"


def test_periodic_subprocess_stream_recorder_creates_nfc_names(tmp_path):
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)
    recorder = _NfdStreamRecorderForTesting(
        executable_command_line=oneshot_command_line, interval_s=5, cryptainer_storage=cryptainer_storage
    )
    assert recorder.sensor_name == "Came\u0301ra"  # Kept as configured

    recorder._current_start_time = datetime(year=2017, month=10, day=11, tzinfo=timezone.utc)
    cryptainer_encryption_stream = recorder._build_cryptainer_encryption_stream()
    cryptainer_encryption_stream.encrypt_chunk(b"some video data")
    cryptainer_encryption_stream.finalize_cryptainer()

    assert [str(name) for name in cryptainer_storage.list_cryptainer_names()] == [
        "20171011_000000_Cam\xe9ra_cryptainer.mp4.crypt.json"
    ]
    assert not any("\u0301" in name for name in os.listdir(tmp_path))


def test_periodic_subprocess_stream_recorder_restarted_within_the_same_second(tmp_path):
    # Cryptainer names have a resolution of one second: a recording restarted within the same second gets the name
    # of the previous one, which is kept instead of being overwritten
    cryptainer_storage = _build_real_cryptainer_storage_for_stream_recorder_testing(tmp_path, skip_signing=True)
    recorder = TestStreamRecorderForTesting(
        executable_command_line=get_longrun_command_line("same_second"),
        interval_s=1,
        cryptainer_storage=cryptainer_storage,
    )
    frozen_date = datetime(year=2017, month=10, day=11, hour=8, tzinfo=timezone.utc)
    with mock.patch("wacryptolib.sensor.get_utc_now_date", return_value=frozen_date), mock.patch(
        "wacryptolib.utilities.workflow_utils.logger"
    ) as workflow_logger_mock:
        recorder.start()
        time.sleep(2.5)  # At least one rollover, whose new recording has the same name
        recorder.stop()
        recorder.join()

    critical_calls = workflow_logger_mock.critical.call_args_list
    assert critical_calls  # Logged, without crashing the sensor thread
    assert all(isinstance(call[0][2], FileExistsError) for call in critical_calls), critical_calls

    cryptainer_names = cryptainer_storage.list_cryptainer_names()
    assert [str(name) for name in cryptainer_names] == ["20171011_080000_test_sensor_cryptainer.testext.crypt.json"]
    assert not cryptainer_storage.list_cryptainer_names(finished=False)  # No leftover of the refused recordings
    payload, _operation_report = cryptainer_storage.decrypt_cryptainer_from_storage(cryptainer_names[0])
    assert b"This is some test data output [same_second]!" in payload  # The first recording


def test_sensor_manager():
    class DummyUnstableSensor(TaskRunnerStateMachineBase):
        def __init__(self, is_broken):
            super().__init__()
            self._is_broken = is_broken

        def start(self):
            super().start()
            if self._is_broken:
                raise OSError("dummy sensor failure on start")

        def stop(self):
            super().stop()
            if self._is_broken:
                raise OSError("dummy sensor failure on stop")

        def join(self):
            super().join()
            if self._is_broken:
                raise OSError("dummy sensor failure on join")

    # First with EMPTY manager

    manager = SensorManager(sensors=[])
    check_sensor_state_machine(manager)

    # Now with FILLED manager

    sensors = [
        DummyUnstableSensor(is_broken=False),
        DummyUnstableSensor(is_broken=False),
        DummyUnstableSensor(is_broken=True),
        DummyUnstableSensor(is_broken=False),
    ]

    manager = SensorManager(sensors=sensors)
    check_sensor_state_machine(manager)

    success_count = manager.start()
    assert success_count == 3
    assert all(sensor.is_running for sensor in manager._sensors)

    success_count = manager.stop()
    assert success_count == 3
    assert not any(sensor.is_running for sensor in manager._sensors)

    success_count = manager.join()
    assert success_count == 3
    assert not any(sensor.is_running for sensor in manager._sensors)
