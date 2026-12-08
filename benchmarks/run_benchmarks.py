import time
import csv
import random
import multiprocessing
import traceback
from multiprocessing.connection import Connection
from typing import Any, Callable, Generic, TypeVar

from pathlib import Path

from eddsa_threshold.eddsa.algorithms.ed25519 import Ed25519
from eddsa_threshold.eddsa.algorithms.ed448 import Ed448
from eddsa_threshold.eddsa.curves.base.edwards_curve import EdwardsCurve
from eddsa_threshold.eddsa.curves.ed25519.ed25519_curve import Ed25519Curve
from eddsa_threshold.eddsa.curves.ed448.ed448_curve import Ed448Curve
from eddsa_threshold.eddsa.keys.ed25519_keypair import Ed25519Keypair
from eddsa_threshold.eddsa.keys.ed448_keypair import Ed448Keypair
from eddsa_threshold.frost.coordinator import FrostCoordinator
from eddsa_threshold.frost.core.base.frost_hashing import FrostHashing
from eddsa_threshold.frost.core.ed25519.frost_hashing import Ed25519FrostHashing
from eddsa_threshold.frost.core.ed448.frost_hashing import Ed448FrostHashing
from eddsa_threshold.frost.core.frost_types import NonceCommitment, SecretShare, SecretValue, SessionId, SigningPackage, VSSCommitment
from eddsa_threshold.frost.participant import FrostParticipant
from eddsa_threshold.frost.trusted_dealer import FrostTrustedDealer


MESSAGE_SIZES = [8, 128, 2048, 16384]
MESSAGE_COUNTS = [8, 128, 512]

PARTICIPANT_COUNTS = [8, 128, 512]  # t=n for FROST

RANDOM_SEED = 42
random.seed(RANDOM_SEED)

T = TypeVar("T")


def _participant_process_main(
    participant_id: int,
    threshold: int,
    max_participants: int,
    curve_name: str,
    connection: Connection,
) -> None:
    try:
        if curve_name == "Ed25519":
            curve = Ed25519Curve()
            hashing = Ed25519FrostHashing()
        elif curve_name == "Ed448":
            curve = Ed448Curve()
            hashing = Ed448FrostHashing()
        else:
            raise ValueError(f"Unsupported FROST curve: {curve_name}")

        participant = FrostParticipant(participant_id, threshold, max_participants, hashing, curve)
    except Exception as error:
        connection.send((None, False, (type(error).__name__, str(error), traceback.format_exc())))
        connection.close()
        return

    connection.send((None, True, None))
    while True:
        request = connection.recv()
        if request is None:
            break

        request_id, operation_name, args = request
        try:
            if operation_name == "reset":
                participant = FrostParticipant(participant_id, threshold, max_participants, hashing, curve)
                result = None
            else:
                result = getattr(participant, operation_name)(*args)
            connection.send((request_id, True, result))
        except Exception as error:
            connection.send(
                (request_id, False, (type(error).__name__, str(error), traceback.format_exc()))
            )

    connection.close()


class ParticipantProcessCall(Generic[T]):
    def __init__(self, process: Any, connection: Connection, request_id: int) -> None:
        self._process = process
        self._connection = connection
        self._request_id = request_id

    def result(self) -> T:
        while not self._connection.poll(0.1):
            if not self._process.is_alive():
                self._process.join()
                raise RuntimeError(f"Participant process exited with status {self._process.exitcode}")

        response_id, succeeded, payload = self._connection.recv()
        if response_id != self._request_id:
            raise RuntimeError("Received an unexpected response from a participant process")
        if not succeeded:
            error_type, message, remote_traceback = payload
            raise RuntimeError(f"Participant raised {error_type}: {message}\n{remote_traceback}")
        return payload


class ParticipantProcess:
    def __init__(self, participant_id: int, threshold: int, max_participants: int, curve_name: str) -> None:
        context = multiprocessing.get_context("spawn")
        self._connection, child_connection = context.Pipe()
        self._process = context.Process(
            target=_participant_process_main,
            args=(participant_id, threshold, max_participants, curve_name, child_connection),
            daemon=True,
        )
        self._process.start()
        child_connection.close()
        self._request_id = 0
        self._closed = False
        try:
            self._wait_until_ready()
        except Exception:
            self._connection.close()
            if self._process.is_alive():
                self._process.terminate()
            self._process.join()
            raise

    def reset(self) -> ParticipantProcessCall[None]:
        return self._submit("reset")

    def set_and_verify_dealer_info(
        self, secret_share: SecretShare, vss_commitment: list[VSSCommitment]
    ) -> ParticipantProcessCall[None]:
        return self._submit("set_and_verify_dealer_info", secret_share, vss_commitment)

    def round_one_commit(self, session_id: SessionId) -> ParticipantProcessCall[NonceCommitment]:
        return self._submit("round_one_commit", session_id)

    def round_two_sign(self, signing_package: SigningPackage) -> ParticipantProcessCall[SecretValue]:
        return self._submit("round_two_sign", signing_package)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._process.is_alive():
            self._connection.send(None)
        self._process.join()
        self._connection.close()

    def _submit(self, operation_name: str, *args: Any) -> ParticipantProcessCall[Any]:
        if self._closed:
            raise RuntimeError("Cannot submit work to a closed participant process")
        self._request_id += 1
        self._connection.send((self._request_id, operation_name, args))
        return ParticipantProcessCall(self._process, self._connection, self._request_id)

    def _wait_until_ready(self) -> None:
        while not self._connection.poll(0.1):
            if not self._process.is_alive():
                self._process.join()
                raise RuntimeError(f"Participant process exited during startup with status {self._process.exitcode}")

        response_id, succeeded, payload = self._connection.recv()
        if response_id is not None:
            raise RuntimeError("Received an invalid startup response from a participant process")
        if not succeeded:
            error_type, message, remote_traceback = payload
            raise RuntimeError(f"Participant startup raised {error_type}: {message}\n{remote_traceback}")


def _wait_for_process_calls(calls: list[ParticipantProcessCall[T]]) -> list[T]:
    return [call.result() for call in calls]


def benchmark_ed25519():
    keypair = Ed25519Keypair.from_private_bytes(random.randbytes(32))

    results = []
    for message_size in MESSAGE_SIZES:
        for message_count in MESSAGE_COUNTS:
            print(f"Benchmarking EdDSA Ed25519 with message size {message_size} bytes and message count {message_count}...")

            messages = [random.randbytes(message_size) for _ in range(message_count)]

            times = []
            for i in range(5):
                start_time = time.time()
                for message in messages:
                    Ed25519.sign(message, keypair)
                end_time = time.time()
                times.append(end_time - start_time)

            times.sort()
            times = times[1:-1]
            avg_time = sum(times) / len(times)
            results.append(("EdDSA", "Ed25519", "sign", message_size, message_count, "", "", avg_time))

            signatures = [Ed25519.sign(message, keypair) for message in messages]
            for i in range(0, len(signatures), 2):
                signatures[i] = random.randbytes(64)

            times = []
            for i in range(5):
                start_time = time.time()
                for j in range(len(messages)):
                    Ed25519.verify(messages[j], signatures[j], keypair.public_bytes)
                end_time = time.time()
                times.append(end_time - start_time)

            times.sort()
            times = times[1:-1]
            avg_time = sum(times) / len(times)
            results.append(("EdDSA", "Ed25519", "verify", message_size, message_count, "", "", avg_time))

    return results


def benchmark_ed448():
    keypair = Ed448Keypair.from_private_bytes(random.randbytes(57))

    results = []
    for message_size in MESSAGE_SIZES:
        for message_count in MESSAGE_COUNTS:
            print(f"Benchmarking EdDSA Ed448 with message size {message_size} bytes and message count {message_count}...")

            messages = [random.randbytes(message_size) for _ in range(message_count)]

            times = []
            for i in range(5):
                start_time = time.time()
                for message in messages:
                    Ed448.sign(message, keypair, b"benchmark")
                end_time = time.time()
                times.append(end_time - start_time)

            times.sort()
            times = times[1:-1]
            avg_time = sum(times) / len(times)
            results.append(("EdDSA", "Ed448", "sign", message_size, message_count, "", "", avg_time))

            signatures = [Ed448.sign(message, keypair, b"benchmark") for message in messages]
            for i in range(0, len(signatures), 2):
                signatures[i] = random.randbytes(114)

            times = []
            for i in range(5):
                start_time = time.time()
                for j in range(len(messages)):
                    Ed448.verify(messages[j], signatures[j], keypair.public_bytes, b"benchmark")
                end_time = time.time()
                times.append(end_time - start_time)

            times.sort()
            times = times[1:-1]
            avg_time = sum(times) / len(times)
            results.append(("EdDSA", "Ed448", "verify", message_size, message_count, "", "", avg_time))

    return results


def _benchmark_frost(
    curve_name: str,
    curve_factory: Callable[[], EdwardsCurve],
    hashing_factory: Callable[[], FrostHashing],
    scalar_size: int,
    setup_runs: int,
):
    results = []
    for participant_count in PARTICIPANT_COUNTS:
        data = 0
        curve = curve_factory()
        hashing = hashing_factory()
        participant_list = list(range(participant_count))
        participant_processes: list[ParticipantProcess] = []
        coordinator: FrostCoordinator | None = None

        try:
            # Wait for every process to initialize before starting protocol setup timings.
            for participant_id in participant_list:
                participant_processes.append(
                    ParticipantProcess(participant_id, participant_count, participant_count, curve_name)
                )

            times = []
            for _ in range(setup_runs):
                start_time = time.time()
                _wait_for_process_calls([process.reset() for process in participant_processes])

                coordinator = FrostCoordinator(participant_count, participant_list, hashing, curve)
                setup_calls: list[ParticipantProcessCall[None]] = []
                participant_connections = {
                    participant_id: lambda share, vss_commitment, process=process: setup_calls.append(
                        process.set_and_verify_dealer_info(share, vss_commitment)
                    )
                    for participant_id, process in zip(participant_list, participant_processes)
                }
                trusted_dealer = FrostTrustedDealer.from_private_bytes(
                    RANDOM_SEED.to_bytes(scalar_size, "little"),
                    participant_count,
                    participant_list,
                    participant_connections,
                    coordinator.set_dealer_info,
                    curve,
                )
                trusted_dealer.keygen()
                _wait_for_process_calls(setup_calls)

                times.append(time.time() - start_time)

            if coordinator is None:
                raise RuntimeError("FROST setup did not create its coordinator")

            times.sort()
            avg_time = sum(times[1:-1]) / len(times[1:-1])
            results.append(("FROST", curve_name, "setup", "", "", participant_count, data, avg_time))

            for message_size in MESSAGE_SIZES:
                for message_count in MESSAGE_COUNTS:
                    print(
                        f"Benchmarking FROST {curve_name} with {participant_count} participants, "
                        f"message size {message_size} bytes and message count {message_count}..."
                    )
                    data = 0
                    messages = [random.randbytes(message_size) for _ in range(message_count)]

                    times = []
                    for i in range(5):
                        print(f"Run {i+1}/5")
                        start_time = time.time()

                        for message in messages:
                            session_id = coordinator.create_signing_session(message)
                            for participant_id in participant_list:
                                coordinator.register_participant_to_session(session_id, participant_id)
                            coordinator.start_signing_session(session_id)

                            commitments = _wait_for_process_calls(
                                [process.round_one_commit(session_id) for process in participant_processes]
                            )
                            for participant_id, commitment in zip(participant_list, commitments):
                                coordinator.receive_commitment(session_id, participant_id, commitment)

                            signing_package = coordinator.create_signing_package(session_id)
                            signature_shares = _wait_for_process_calls(
                                [process.round_two_sign(signing_package) for process in participant_processes]
                            )
                            for participant_id, signature_share in zip(participant_list, signature_shares):
                                coordinator.receive_signature_share(session_id, participant_id, signature_share)

                            coordinator.aggregate(session_id)

                        times.append(time.time() - start_time)

                    session_id_size = 2 * scalar_size
                    data += (session_id_size + 2 + 4 * scalar_size) * participant_count * message_count
                    data += (
                        session_id_size
                        + message_size
                        + 2 * participant_count
                        + (2 + 2 * scalar_size) * participant_count
                    ) * participant_count * message_count
                    data += (session_id_size + 2 + scalar_size) * participant_count * message_count

                    times.sort()
                    avg_time = sum(times[1:-1]) / len(times[1:-1])
                    results.append(("FROST", curve_name, "sign", message_size, message_count, participant_count, data, avg_time))
        finally:
            for process in participant_processes:
                process.close()

    return results


def benchmark_frost_ed25519():
    return _benchmark_frost("Ed25519", Ed25519Curve, Ed25519FrostHashing, 32, 5)


def benchmark_frost_ed448():
    return _benchmark_frost("Ed448", Ed448Curve, Ed448FrostHashing, 57, 5)


if __name__ == "__main__":
    output_path = Path("benchmarks.csv")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with output_path.open("w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["Algorithm", "Curve", "Operation", "Message Size (bytes)", "Message Count", "Threshold (t)", "Data Transferred (bytes)", "Average Time (s)"])
        writer.writerows(benchmark_frost_ed25519())
        writer.writerows(benchmark_frost_ed448())
        writer.writerows(benchmark_ed25519())
        writer.writerows(benchmark_ed448())
