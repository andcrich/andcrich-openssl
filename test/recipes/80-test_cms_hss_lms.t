#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT data_file);
use OpenSSL::Test::Utils;

BEGIN {
    setup("test_cms_hss_lms");
}

plan skip_all => "HSS/LMS CMS verification requires LMS and CMS"
    if disabled("lms") || disabled("cms");

plan tests => 8;

sub verify_cms {
    my ($name, $cert, $data, $ca) = @_;
    $ca //= $cert;

    return run(app(["openssl", "cms", "-verify", "-binary", "-nointern",
                    "-no_check_time", "-inform", "DER",
                    "-in", data_file($name),
                    "-content", data_file($data),
                    "-certfile", data_file($cert),
                    "-CAfile", data_file($ca)], stdout => 0));
}

ok(verify_cms("shake-direct.p7s", "shake-cert.pem", "shake-content.txt"),
   "Verify detached single-tree SHAKE256 HSS/LMS");
ok(verify_cms("shake-attrs.p7s", "shake-cert.pem", "shake-content.txt"),
   "Verify detached SHAKE256 HSS/LMS with signed attributes");
ok(verify_cms("hss-direct.p7s", "hss-cert.pem", "hss-content.bin"),
   "Verify detached two-tree SHAKE256 HSS/LMS");
ok(verify_cms("hss-direct.p7s", "mldsa-issued-hss-cert.pem", "hss-content.bin",
              "mldsa-issuer.pem"),
   "Verify SHAKE256 HSS/LMS with a certificate issued by ML-DSA-87");
ok(verify_cms("sha256-direct.p7s", "sha256-cert.pem", "sha256-content.txt"),
   "Verify detached SHA256 HSS/LMS");
ok(!verify_cms("shake-direct.p7s", "shake-cert.pem", "sha256-content.txt"),
   "Reject different detached content");
ok(!verify_cms("shake-attrs.p7s", "shake-cert.pem", "sha256-content.txt"),
   "Reject different content with signed attributes");
ok(!verify_cms("hss-direct.p7s", "shake-cert.pem", "hss-content.bin"),
   "Reject an unrelated certificate");
