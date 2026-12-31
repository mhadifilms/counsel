#!/bin/sh
# Builds the first look at each hook event into native/quick-filter-<id>, and keeps it
# only when it decides every case in the tests exactly like src/quick-filter.mjs.
# Needs Linux x86_64, Node 22, and clang and lld 16 or newer. Without this file Counsel runs on Node alone.
set -eu
cd "$(dirname "$0")"
version=0.0.28
archive=blood-$version-linux-x86_64.tar.gz
sum=6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b
id=$(cat main.blood ../src/quick-filter.mjs | sha256sum | cut -c1-12)

dir=build-$$
mkdir -p $dir/tools $dir/source
trap 'rm -rf $dir' EXIT
wget -q -O $dir/$archive "https://github.com/anomalyco/blood/releases/download/v$version/$archive"
echo "$sum  $dir/$archive" | sha256sum -c -
tar xzf $dir/$archive -C $dir/tools
cp main.blood package.blood $dir/source/
(cd $dir/source && PATH="$PWD/../tools:$PATH" BLOOD_CPU=generic blood build filter.main -o ../quick-filter --opt 3 --lto thin)
(cd .. && QUICK_FILTER=native/$dir/quick-filter node --test test/quick-filter.test.mjs)
rm -f quick-filter-*
mv $dir/quick-filter "quick-filter-$id"
echo "Built native/quick-filter-$id"
