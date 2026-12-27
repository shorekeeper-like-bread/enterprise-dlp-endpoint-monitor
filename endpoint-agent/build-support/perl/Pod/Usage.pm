# configdata.pm của OpenSSL chỉ gọi pod2usage khi được yêu cầu in trợ giúp.
package Pod::Usage;
use strict;

sub import { no strict 'refs'; *{caller() . '::pod2usage'} = sub { die "pod2usage: @_\n" } }
1;
