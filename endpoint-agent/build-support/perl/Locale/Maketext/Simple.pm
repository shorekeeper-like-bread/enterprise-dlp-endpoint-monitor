# Perl của Git for Windows bỏ module này, còn Configure của OpenSSL cần nó qua IPC::Cmd.
# Chỉ để in thông báo lỗi nên không cần dịch: thay %1, %2… bằng tham số.
package Locale::Maketext::Simple;
use strict;

sub import {
    my $pkg = caller;
    no strict 'refs';
    *{"${pkg}::loc"} = sub { my $s = shift; my @a = @_; $s =~ s/%(\d+)/$a[$1 - 1] \/\/ ''/ge; $s };
    *{"${pkg}::loc_lang"} = sub { 1 };
}
1;
