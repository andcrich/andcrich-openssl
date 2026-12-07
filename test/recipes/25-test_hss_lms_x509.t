#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT srctop_file);
use OpenSSL::Test::Utils;

BEGIN {
    setup("test_hss_lms_x509");
}

plan skip_all => "HSS/LMS certificate verification requires LMS"
    if disabled("lms");

plan tests => 4;

sub verify_self_signed {
    my ($cert) = @_;
    return run(app(["openssl", "verify", "-check_ss_sig", "-no_check_time",
                    "-trusted", $cert, $cert], stdout => 0));
}

my @fixtures = ("test", "recipes", "80-test_cms_hss_lms_data");
my $single = srctop_file(@fixtures, "shake-cert.pem");
my $multi = srctop_file(@fixtures, "hss-cert.pem");
my $bad = "bad-hss-cert.pem";

ok(verify_self_signed($single), "Verify a single-tree HSS/LMS certificate");
ok(verify_self_signed($multi), "Verify a multi-tree HSS/LMS certificate");
ok(run(app(["openssl", "x509", "-in", $multi, "-badsig", "-out", $bad])),
   "Corrupt the certificate signature");
ok(!verify_self_signed($bad), "Reject the corrupted certificate signature");
