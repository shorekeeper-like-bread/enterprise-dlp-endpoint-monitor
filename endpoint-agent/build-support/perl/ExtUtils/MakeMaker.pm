# IPC::Cmd::can_run chỉ dùng MM->maybe_command từ module này.
package ExtUtils::MakeMaker;
our $VERSION = '7.70';

package MM;
use strict;

sub maybe_command {
    my (undef, $file) = @_;
    -f "$file$_" && return "$file$_" for '', '.exe';
    return;
}
1;
