import asyncio
import os
import shutil
import tempfile
from pathlib import Path

import pyshark
from pyshark.capture.capture import TSharkCrashException, TSharkVersionException
from pyshark.tshark.tshark import TSharkNotFoundException
from scapy.packet import Raw
from scapy.utils import PcapWriter

from app.packet_analysis.scapy_analyzer import (
    PacketAnalysisError,
    analyze_with_scapy,
)
from app.schemas.analysis import PacketDetails


class TsharkUnavailableError(RuntimeError):
    pass


def _resolve_tshark_path() -> str:
    configured_path = os.getenv("NETSEC_TSHARK_PATH")
    if configured_path:
        if not Path(configured_path).is_file():
            raise TsharkUnavailableError(
                "NETSEC_TSHARK_PATH does not point to an existing tshark executable."
            )
        return configured_path

    executable = shutil.which("tshark")
    if executable is None:
        raise TsharkUnavailableError(
            "TShark was not found. Install Wireshark or set NETSEC_TSHARK_PATH."
        )
    return executable


def analyze_with_tshark(packet_bytes: bytes) -> PacketDetails:
    tshark_path = _resolve_tshark_path()
    details = analyze_with_scapy(packet_bytes)
    pcap_path = None
    capture = None
    event_loop = asyncio.new_event_loop()

    try:
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as pcap_file:
            pcap_path = pcap_file.name

        writer = PcapWriter(pcap_path, linktype=101, sync=True)
        try:
            writer.write(Raw(load=packet_bytes))
        finally:
            writer.close()

        capture = pyshark.FileCapture(
            pcap_path,
            keep_packets=False,
            display_filter="ip",
            tshark_path=tshark_path,
            eventloop=event_loop,
        )
        tshark_packet = next(iter(capture), None)
        if tshark_packet is None:
            raise PacketAnalysisError("TShark did not decode an IPv4 packet.")
        transport = getattr(tshark_packet, details.protocol.lower(), None)
        if transport is None:
            raise PacketAnalysisError(
                f"TShark did not decode an IPv4/{details.protocol} packet."
            )

        decoded = {
            "source_ip": tshark_packet.ip.src,
            "destination_ip": tshark_packet.ip.dst,
            "ttl": int(tshark_packet.ip.ttl),
            "protocol": details.protocol,
        }
        expected = {
            "source_ip": details.source_ip,
            "destination_ip": details.destination_ip,
            "ttl": details.ttl,
            "protocol": details.protocol,
        }
        if details.source_port is not None and details.destination_port is not None:
            decoded["source_port"] = int(transport.srcport)
            decoded["destination_port"] = int(transport.dstport)
            expected["source_port"] = details.source_port
            expected["destination_port"] = details.destination_port
        if decoded != expected:
            raise PacketAnalysisError("Scapy and TShark decoded different packet headers.")

        layer_stack = [layer.layer_name.upper() for layer in tshark_packet.layers]
        return details.model_copy(update={"layer_stack": layer_stack})
    except TSharkNotFoundException as error:
        raise TsharkUnavailableError(
            "TShark could not be started. Check the Wireshark installation and NETSEC_TSHARK_PATH."
        ) from error
    except TSharkVersionException as error:
        raise TsharkUnavailableError(
            "The installed TShark version is incompatible with PyShark."
        ) from error
    except TSharkCrashException as error:
        raise PacketAnalysisError("TShark failed to decode the retained packet.") from error
    finally:
        if capture is not None:
            capture.close()
        event_loop.close()
        if pcap_path is not None:
            os.unlink(pcap_path)
