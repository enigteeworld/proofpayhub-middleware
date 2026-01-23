from __future__ import annotations

import os
import time
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple, Any, Dict, List

from eth_utils import to_checksum_address  # type: ignore
from hexbytes import HexBytes  # type: ignore
from web3 import Web3  # type: ignore
from web3.contract import Contract  # type: ignore

from .schemas import ChainMatch

logger = logging.getLogger(__name__)

# Environment/config
FLARE_RPC = os.getenv("FLARE_RPC_URL", "https://coston2-api.flare.network/ext/C/rpc")
PRIVATE_KEY = os.getenv("ANCHOR_PRIVATE_KEY")  # hex string, with or without 0x
CONTRACT_ADDR = os.getenv("ANCHOR_CONTRACT_ADDR")  # 0x...
ABI_PATH = os.getenv("ANCHOR_ABI_PATH", "contracts/EvidenceAnchor.abi.json")
LOOKBACK_BLOCKS = int(os.getenv("ANCHOR_LOOKBACK_BLOCKS", "50000"))

# Minimal ABI fallback if ABI file not found.
# Matches your deployed EvidenceAnchor ABI: anchor(bytes32), anchored(bytes32), EvidenceAnchored event
FALLBACK_ABI: List[Dict[str, Any]] = [
    {
        "type": "function",
        "name": "anchor",
        "stateMutability": "nonpayable",
        "inputs": [{"name": "hash", "type": "bytes32"}],
        "outputs": [],
    },
    {
        "type": "function",
        "name": "anchored",
        "stateMutability": "view",
        "inputs": [{"name": "hash", "type": "bytes32"}],
        "outputs": [{"name": "", "type": "bool"}],
    },
    {
        "type": "event",
        "name": "EvidenceAnchored",
        "inputs": [
            {"indexed": False, "name": "bundleHash", "type": "bytes32"},
            {"indexed": True, "name": "sender", "type": "address"},
            {"indexed": False, "name": "ts", "type": "uint256"},
        ],
        "anonymous": False,
    },
]

_w3: Optional[Web3] = None
_contract: Optional[Contract] = None


def _normalize_private_key(pk: str) -> str:
    pk = (pk or "").strip()
    if not pk:
        return pk
    return pk if pk.startswith("0x") else "0x" + pk


def _hex32_from_prefixed(hex_str: str) -> bytes:
    if not isinstance(hex_str, str) or not hex_str.startswith("0x"):
        raise ValueError("bundle_hash must be 0x-prefixed hex string")
    hex_body = hex_str[2:]
    if len(hex_body) != 64:
        raise ValueError("bundle_hash must be 32-byte (64 hex chars)")
    return int(hex_body, 16).to_bytes(32, "big")


def _load_web3() -> Web3:
    global _w3
    if _w3 is None:
        _w3 = Web3(Web3.HTTPProvider(FLARE_RPC))
    return _w3


def _load_contract() -> Tuple[Web3, Contract]:
    global _contract
    w3 = _load_web3()

    # Load ABI
    abi: List[Dict[str, Any]]
    if ABI_PATH and Path(ABI_PATH).exists():
        import json

        loaded = json.loads(Path(ABI_PATH).read_text(encoding="utf-8"))

        # Your ABI file is a plain list. Some tools write {"abi":[...]}.
        if isinstance(loaded, dict) and isinstance(loaded.get("abi"), list):
            abi = loaded["abi"]
        elif isinstance(loaded, list):
            abi = loaded
        else:
            abi = FALLBACK_ABI
    else:
        abi = FALLBACK_ABI

    if not CONTRACT_ADDR:
        raise RuntimeError("ANCHOR_CONTRACT_ADDR is not set")

    address = to_checksum_address(CONTRACT_ADDR)
    contract = w3.eth.contract(address=address, abi=abi)

    _contract = contract
    return w3, contract


def _estimate_fees_eip1559(w3: Web3) -> Optional[Tuple[int, int]]:
    """
    Returns (maxFeePerGas, maxPriorityFeePerGas) if chain supports fee_history,
    else None.
    """
    try:
        history = w3.eth.fee_history(5, "latest", [10, 50, 90])
        base_fees = history["baseFeePerGas"]
        base = int(base_fees[-1])

        tip = int(2e9)  # 2 gwei baseline
        try:
            prio = history.get("reward", [])
            if prio and prio[-1]:
                tip = max(tip, int(prio[-1][1]))  # 50th percentile
        except Exception:
            pass

        max_priority = tip
        max_fee = base * 2 + max_priority
        return max_fee, max_priority
    except Exception:
        return None


def _build_tx_anchor(
    w3: Web3, contract: Contract, from_addr: str, bundle_hash32: bytes
) -> Dict[str, Any]:
    """
    Builds a transaction for EvidenceAnchor.anchor(bytes32).
    """
    func = contract.functions.anchor(bundle_hash32)

    tx: Dict[str, Any] = {
        "from": from_addr,
        "nonce": w3.eth.get_transaction_count(from_addr, "pending"),
        "chainId": w3.eth.chain_id,
    }

    # Try EIP-1559 first (if supported)
    fees = _estimate_fees_eip1559(w3)
    if fees:
        max_fee, max_priority = fees
        tx.update(
            {
                "type": 2,
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": max_priority,
            }
        )
    else:
        tx.update({"gasPrice": w3.eth.gas_price})

    # Gas estimate + safety margin
    try:
        gas_est = func.estimate_gas({"from": from_addr})
        gas_est = int(gas_est * 1.2)
    except Exception:
        gas_est = 200_000

    tx["gas"] = gas_est

    built = func.build_transaction(tx)
    return built


def anchor_bundle(bundle_hash_hex: str) -> Tuple[str, int]:
    """
    Anchors the 32-byte bundle hash on-chain by calling EvidenceAnchor.anchor(bytes32).
    Returns (txid_hex, blockNumber) after waiting for confirmation.
    """
    if not PRIVATE_KEY:
        raise RuntimeError("ANCHOR_PRIVATE_KEY is not set")

    pk = _normalize_private_key(PRIVATE_KEY)

    w3, contract = _load_contract()
    acct = w3.eth.account.from_key(pk)
    from_addr = acct.address

    bundle_hash32 = _hex32_from_prefixed(bundle_hash_hex)

    # Optional: if contract has anchored() and it already exists, skip tx
    try:
        already = contract.functions.anchored(bundle_hash32).call()
        if already:
            raise RuntimeError("already_anchored")
    except Exception:
        # ignore if call fails / method missing
        pass

    logger.info(f"Anchoring bundle hash: {bundle_hash_hex} from {from_addr}")

    last_err: Optional[Exception] = None

    for attempt in range(3):
        try:
            tx = _build_tx_anchor(w3, contract, from_addr, bundle_hash32)
            signed = acct.sign_transaction(tx)

            tx_hash = w3.eth.send_raw_transaction(signed.rawTransaction)
            logger.debug(f"Transaction sent: {tx_hash.hex()}, waiting for confirmation...")

            receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=180)

            if receipt and receipt.get("status", 1) == 1:
                logger.info(
                    f"Bundle anchored: hash={bundle_hash_hex}, tx={tx_hash.hex()}, block={receipt['blockNumber']}"
                )
                return tx_hash.hex(), int(receipt["blockNumber"])

            last_err = RuntimeError("Transaction failed with status != 1")
            logger.warning(f"Transaction failed with status != 1: {tx_hash.hex()}")

        except Exception as e:
            last_err = e
            logger.warning(f"Anchoring attempt {attempt + 1}/3 failed: {e}")
            time.sleep(1 + attempt)

    if last_err:
        logger.error(f"Failed to anchor bundle after 3 attempts: {last_err}")
        raise last_err

    raise RuntimeError("Unknown error anchoring bundle")


def find_anchor(bundle_hash_hex: str) -> ChainMatch:
    """
    Attempts to find the EvidenceAnchored event for the given bundle hash.
    Returns ChainMatch(matches, txid?, anchored_at?).
    """
    try:
        w3, contract = _load_contract()
    except Exception as e:
        logger.debug(f"Failed to load contract for anchor lookup: {e}")
        return ChainMatch(matches=False)

    try:
        bundle_hash32 = _hex32_from_prefixed(bundle_hash_hex)
    except Exception as e:
        logger.debug(f"Invalid bundle hash format: {bundle_hash_hex}, error: {e}")
        return ChainMatch(matches=False)

    latest = w3.eth.block_number
    from_block = max(0, latest - LOOKBACK_BLOCKS)
    address = to_checksum_address(CONTRACT_ADDR)  # type: ignore

    # Explicit topic0 for EvidenceAnchored(bytes32,address,uint256)
    topic0 = Web3.keccak(text="EvidenceAnchored(bytes32,address,uint256)").hex()

    chunk = int(os.getenv("ANCHOR_CHUNK_SIZE", "500"))
    end = latest

    while end >= from_block:
        start = max(from_block, end - chunk + 1)

        try:
            logs = w3.eth.get_logs(
                {
                    "fromBlock": start,
                    "toBlock": end,
                    "address": address,
                    "topics": [topic0],
                }
            )
        except Exception:
            chunk = max(50, chunk // 2)
            end = start - 1
            continue

        for log in reversed(logs):
            try:
                decoded = contract.events.EvidenceAnchored().process_log(log)  # type: ignore
                ev_hash = decoded["args"].get("bundleHash")

                if isinstance(ev_hash, HexBytes):
                    ev_hash = bytes(ev_hash)

                if isinstance(ev_hash, bytes) and ev_hash == bundle_hash32:
                    tx_hash = log["transactionHash"].hex()
                    blk = w3.eth.get_block(log["blockNumber"])
                    ts = blk.get("timestamp")
                    anchored_at = (
                        datetime.fromtimestamp(ts, tz=timezone.utc) if isinstance(ts, int) else None
                    )
                    logger.info(
                        f"Found anchor: hash={bundle_hash_hex}, tx={tx_hash}, block={log['blockNumber']}"
                    )
                    return ChainMatch(matches=True, txid=tx_hash, anchored_at=anchored_at)
            except Exception:
                continue

        end = start - 1

    return ChainMatch(matches=False)

