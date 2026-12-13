import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import boto3
from botocore.exceptions import BotoCoreError, ClientError


logging.basicConfig(level=logging.INFO)
sts = boto3.client("sts")


class CallerIdentityHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return

        try:
            result = sts.get_caller_identity()
            status = 200
        except (BotoCoreError, ClientError):
            logging.exception("Unable to retrieve the caller identity")
            result = {"error": "Unable to retrieve the caller identity"}
            status = 502

        body = json.dumps(result).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer(("0.0.0.0", 8080), CallerIdentityHandler)
    logging.info("Serving caller identity on port 8080")
    server.serve_forever()


if __name__ == "__main__":
    main()
