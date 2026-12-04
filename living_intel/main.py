"""
Living Threat Intelligence Platform main entry point
Self updating, plugin based threat intelligence platform with live feeds
"""
import asyncio
import logging
import signal
import sys
import os
import time
from typing import Dict, Any

from .platform import LivingIntelPlatform, configured_value
from .api import create_app
from . import log_redact
from aiohttp import web


def setup_logging(level: str = "INFO"):
    """Setup logging configuration"""
    handlers = [logging.StreamHandler(sys.stdout)]
    if os.path.isdir("/var/log/living_intel"):
        try:
            handlers.append(logging.FileHandler("/var/log/living_intel/platform.log"))
        except OSError:
            # A read only root filesystem or a wrong owner must not stop the service
            pass
    # force=True replaces any handler attached earlier, so lines print once
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        handlers=handlers,
        force=True,
    )
    # Mask API keys, tokens and passwords in every line, including third party libraries
    log_redact.install(logging.getLogger().handlers)
    # Docker health checks hit the API every few seconds, keep them out of the log
    logging.getLogger("aiohttp.access").setLevel(logging.WARNING)


def _port() -> int:
    try:
        port = int(os.getenv("LIVING_INTEL_PORT", "8080"))
    except ValueError:
        return 8080
    return port if 1 <= port <= 65535 else 8080


def get_config() -> Dict[str, Any]:
    """Get platform configuration from environment"""
    return {
        "postgres": os.getenv("DATABASE_URL"),
        "redis": os.getenv("REDIS_URL", "redis://localhost:6379"),
        "virustotal_api_key": os.getenv("VT_API_KEY"),
        "otx_api_key": os.getenv("OTX_API_KEY"),
        "github_token": os.getenv("GITHUB_TOKEN"),
        "misp_url": os.getenv("MISP_URL"),
        "misp_key": os.getenv("MISP_KEY"),
        "opencti_url": configured_value(os.getenv("OPENCTI_URL")),
        "opencti_token": configured_value(os.getenv("OPENCTI_TOKEN")),
        "taxii_url": configured_value(os.getenv("TAXII_URL")),
        "taxii_user": configured_value(os.getenv("TAXII_USER")),
        "taxii_pass": configured_value(os.getenv("TAXII_PASS")),
        "maxmind_license_key": os.getenv("MAXMIND_LICENSE_KEY"),
        "hybrid_analysis_api_key": os.getenv("HYBRID_ANALYSIS_API_KEY"),
        "greynoise_api_key": os.getenv("GREYNOISE_API_KEY"),
        "shodan_api_key": os.getenv("SHODAN_API_KEY"),
        "passivetotal_username": configured_value(os.getenv("PASSIVETOTAL_USERNAME")),
        "passivetotal_api_key": configured_value(os.getenv("PASSIVETOTAL_API_KEY")),
        "host": os.getenv("LIVING_INTEL_HOST", "0.0.0.0"),
        "port": _port(),
        "log_level": os.getenv("LOG_LEVEL", "INFO")
    }


async def start_platform(platform: LivingIntelPlatform):
    """Initialize and start the platform, recording the outcome on it.

    Failures are logged and stored on the platform so the health endpoint can
    report them. The process keeps serving requests either way.
    """
    logger = logging.getLogger(__name__)
    try:
        await platform.initialize()
        await platform.start()
        platform.startup_error = None
        platform.startup_state = "ready"
        logger.info("Living Intel Platform ready")
    except asyncio.CancelledError:
        raise
    except Exception as e:
        logger.exception("Platform startup failed")
        # Connection errors can carry a DSN, so the text is redacted before the health endpoint shows it
        platform.startup_error = log_redact.redact_exception(e, limit=500)
        platform.startup_state = "failed"


async def main():
    """Main entry point"""
    config = get_config()
    setup_logging(config["log_level"])
    
    logger = logging.getLogger(__name__)
    logger.info("Starting Living Threat Intelligence Platform")
    
    platform = LivingIntelPlatform(config)
    platform.metrics["start_time"] = time.time()
    app = create_app(platform)
    runner = web.AppRunner(app, keepalive_timeout=30, shutdown_timeout=10)
    startup_task = None
    
    try:
        # Open the web server first so health is always answerable
        await runner.setup()
        site = web.TCPSite(runner, config["host"], config["port"])
        await site.start()
        logger.info(f"Living Intel Platform API running on http://{config['host']}:{config['port']}")
        
        loop = asyncio.get_running_loop()
        stop_event = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop_event.set)
        
        # Initialize in the background so a failure never stops the server
        startup_task = asyncio.create_task(start_platform(platform))
        await stop_event.wait()
        logger.info("Shutdown signal received")
    finally:
        if startup_task and not startup_task.done():
            startup_task.cancel()
            await asyncio.gather(startup_task, return_exceptions=True)
        await runner.cleanup()
        try:
            await platform.stop()
        except Exception:
            logger.exception("Error while stopping platform")
        logger.info("Shutdown complete")




if __name__ == "__main__":
    asyncio.run(main())
