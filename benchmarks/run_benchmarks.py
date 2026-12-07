import time
import csv
import random

from pathlib import Path

from eddsa_threshold.eddsa.algorithms.ed25519 import Ed25519
from eddsa_threshold.eddsa.algorithms.ed448 import Ed448
from eddsa_threshold.eddsa.curves.ed25519.ed25519_curve import Ed25519Curve
from eddsa_threshold.eddsa.curves.ed448.ed448_curve import Ed448Curve
from eddsa_threshold.eddsa.keys.ed25519_keypair import Ed25519Keypair
from eddsa_threshold.eddsa.keys.ed448_keypair import Ed448Keypair
from eddsa_threshold.frost.coordinator import FrostCoordinator
from eddsa_threshold.frost.core.ed25519.frost_hashing import Ed25519FrostHashing
from eddsa_threshold.frost.core.ed448.frost_hashing import Ed448FrostHashing
from eddsa_threshold.frost.participant import FrostParticipant
from eddsa_threshold.frost.trusted_dealer import FrostTrustedDealer


MESSAGE_SIZES = [8, 128, 1024, 16384]
MESSAGE_COUNTS = [8, 128, 1024]

PARTICIPANT_COUNTS = [8, 128, 1024]  # t=n for FROST

RANDOM_SEED = 42
random.seed(RANDOM_SEED)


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


def benchmark_frost_ed25519():
    results = []
    for participant_count in PARTICIPANT_COUNTS:
        
        data = 0
        
        curve = Ed25519Curve()
        hashing = Ed25519FrostHashing()
        
        trusted_dealer = None
        coordinator = None
        participants = None
        participant_list = [i for i in range(participant_count)]
        
        times = []
        for i in range(10):  # Run each benchmark 10 times
            start_time = time.time()
            
            participants = [FrostParticipant(participant_id, participant_count, participant_count, hashing, curve) for participant_id in participant_list]
            coordinator = FrostCoordinator(participant_count, participant_list, hashing, curve)

            trusted_dealer = FrostTrustedDealer.from_private_bytes(RANDOM_SEED.to_bytes(32, "little"), participant_count, participant_list, {p.PARTICIPANT_ID: p.set_and_verify_dealer_info for p in participants}, coordinator.set_dealer_info, curve)
            trusted_dealer.keygen()
            
            end_time = time.time()
            times.append(end_time - start_time)
        
        times.sort()
        times = times[1:-1]
        avg_time = sum(times) / len(times)
        results.append(("FROST", "Ed25519", "setup", "", "", participant_count, data, avg_time))

        for message_size in MESSAGE_SIZES:
            for message_count in MESSAGE_COUNTS:
                print(f"Benchmarking FROST Ed25519 with {participant_count} participants, message size {message_size} bytes and message count {message_count}...")
                data = 0
        
                messages = [random.randbytes(message_size) for _ in range(message_count)]
        
                times = []
                for i in range(5):  # Run each benchmark 5 times
                    print(f"Run {i+1}/5")
                    
                    start_time = time.time()
                    
                    for message in messages:
                        session_id = coordinator.create_signing_session(message)
                        for participant in participant_list:
                            coordinator.register_participant_to_session(session_id, participant)
                        coordinator.start_signing_session(session_id)
                        
                        for participant in participants:
                            coordinator.receive_commitment(session_id, participant.PARTICIPANT_ID, participant.round_one_commit(session_id))
                            
                        signing_package = coordinator.create_signing_package(session_id)
                        for participant in participants:
                            coordinator.receive_signature_share(session_id, participant.PARTICIPANT_ID, participant.round_two_sign(signing_package))
                            
                        signature = coordinator.aggregate(session_id)
                        
                    end_time = time.time()
                    times.append(end_time - start_time)
                    
                # receive commitment: participant sends session_id, participant_id, commitment -> coordinator (64 byte + 2 byte + 2 commitments of 2 ints each < L) * participant_count
                data += (64 + 2 + 2 * 2 * 32) * participant_count * message_count
                
                # receive signature share: 
                # coordinator sends signing package (session_id, message, participant_ids, commitments) -> participant (64 byte + message_size + 2 byte * participant_count + (2 byte + 2 commitments of 2 ints each < L) * participant_count) * participant_count * message_count
                data += (64 + message_size + 2 * participant_count + (2 + 2 * 32) * participant_count) * participant_count * message_count
                # participant sends session_id, participant_id, signature share -> coordinator (64 byte + 2 byte + 1 signature share of 1 int < L) * participant_count * message_count
                data += (64 + 2 + 1 * 32) * participant_count * message_count
        
                times.sort()
                times = times[1:-1]
                avg_time = sum(times) / len(times)
                results.append(("FROST", "Ed25519", "sign", message_size, message_count, participant_count, data, avg_time))
    
    return results


def benchmark_frost_ed448():
    results = []
    for participant_count in PARTICIPANT_COUNTS:
        
        data = 0
        
        curve = Ed448Curve()
        hashing = Ed448FrostHashing()
        
        trusted_dealer = None
        coordinator = None
        participants = None
        participant_list = [i for i in range(participant_count)]
        
        times = []
        for i in range(5):
            start_time = time.time()
            
            participants = [FrostParticipant(participant_id, participant_count, participant_count, hashing, curve) for participant_id in participant_list]
            coordinator = FrostCoordinator(participant_count, participant_list, hashing, curve)

            trusted_dealer = FrostTrustedDealer.from_private_bytes(RANDOM_SEED.to_bytes(57, "little"), participant_count, participant_list, {p.PARTICIPANT_ID: p.set_and_verify_dealer_info for p in participants}, coordinator.set_dealer_info, curve)
            trusted_dealer.keygen()
            
            end_time = time.time()
            times.append(end_time - start_time)
        
        times.sort()
        times = times[1:-1]
        avg_time = sum(times) / len(times)
        results.append(("FROST", "Ed448", "setup", "", "", participant_count, data, avg_time))

        for message_size in MESSAGE_SIZES:
            for message_count in MESSAGE_COUNTS:
                print(f"Benchmarking FROST Ed448 with {participant_count} participants, message size {message_size} bytes and message count {message_count}...")
                data = 0
        
                messages = [random.randbytes(message_size) for _ in range(message_count)]
        
                times = []
                for i in range(5):
                    print(f"Run {i+1}/5")
                    
                    start_time = time.time()
                    
                    for message in messages:
                        session_id = coordinator.create_signing_session(message)
                        for participant in participant_list:
                            coordinator.register_participant_to_session(session_id, participant)
                        coordinator.start_signing_session(session_id)
                        
                        for participant in participants:
                            coordinator.receive_commitment(session_id, participant.PARTICIPANT_ID, participant.round_one_commit(session_id))
                            
                        signing_package = coordinator.create_signing_package(session_id)
                        for participant in participants:
                            coordinator.receive_signature_share(session_id, participant.PARTICIPANT_ID, participant.round_two_sign(signing_package))
                            
                        signature = coordinator.aggregate(session_id)
                        
                    end_time = time.time()
                    times.append(end_time - start_time)
                    
                # receive commitment: participant sends session_id, participant_id, commitment -> coordinator (64 byte + 2 byte + 2 commitments of 2 ints each < L) * participant_count
                data += (114 + 2 + 2 * 2 * 57) * participant_count * message_count
                
                # receive signature share: 
                # coordinator sends signing package (session_id, message, participant_ids, commitments) -> participant (64 byte + message_size + 2 byte * participant_count + (2 byte + 2 commitments of 2 ints each < L) * participant_count) * participant_count * message_count
                data += (114 + message_size + 2 * participant_count + (2 + 2 * 57) * participant_count) * participant_count * message_count
                # participant sends session_id, participant_id, signature share -> coordinator (64 byte + 2 byte + 1 signature share of 1 int < L) * participant_count * message_count
                data += (114 + 2 + 1 * 57) * participant_count * message_count
        
                times.sort()
                times = times[1:-1]
                avg_time = sum(times) / len(times)
                results.append(("FROST", "Ed448", "sign", message_size, message_count, participant_count, data, avg_time))
    
    return results
    


if __name__ == "__main__":
    output_path = Path("benchmarks/benchmarks.csv")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with output_path.open("w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["Algorithm", "Curve", "Operation", "Message Size (bytes)", "Message Count", "Threshold (t)", "Data Transferred (bytes)", "Average Time (s)"])
        writer.writerows(benchmark_frost_ed25519())
        writer.writerows(benchmark_frost_ed448())
        writer.writerows(benchmark_ed25519())
        writer.writerows(benchmark_ed448())
