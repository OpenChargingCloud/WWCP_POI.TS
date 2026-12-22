// Writes src/network/ordinalCasing.ts: the simple upper case of every character beyond ASCII as .NET compares texts
// by StringComparison.OrdinalIgnoreCase, from the tables of the .NET runtime it runs on.
//
//   dotnet run scripts/ordinal-casing.cs
//
// Within the Basic Multilingual Plane, OrdinalIgnoreCase compares characters by System.Globalization.OrdinalCasing.ToUpper,
// beyond it by System.Globalization.CharUnicodeInfo.ToUpper; neither is public, so both are read by reflection. Every
// mapping is checked against string.Equals(..., StringComparison.OrdinalIgnoreCase), and none may lead to ASCII.

using System.Globalization;
using System.Reflection;
using System.Text;

const BindingFlags Internal = BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public;

var ordinalCasing = typeof(string).Assembly.GetType("System.Globalization.OrdinalCasing")!.GetMethod("ToUpper", Internal, [ typeof(char) ])!;
var unicodeInfo   = typeof(CharUnicodeInfo).GetMethod("ToUpper", Internal, [ typeof(uint) ])!;

var entries = new List<(int From, int To)>();

for (var codePoint = 0x80; codePoint <= 0x10FFFF; codePoint++) {

    if (codePoint is >= 0xD800 and <= 0xDFFF)
        continue;

    var upper = codePoint <= 0xFFFF
                    ? (int) (char) ordinalCasing.Invoke(null, [ (char) codePoint ])!
                    : (int) (uint) unicodeInfo.  Invoke(null, [ (uint) codePoint ])!;

    if (upper == codePoint)
        continue;

    if (upper < 0x80)
        throw new Exception($"U+{codePoint:X4} would be compared as the ASCII U+{upper:X4}!");

    if (!String.Equals(Char.ConvertFromUtf32(codePoint), Char.ConvertFromUtf32(upper), StringComparison.OrdinalIgnoreCase))
        throw new Exception($"U+{codePoint:X4} and U+{upper:X4} are not equal by OrdinalIgnoreCase!");

    entries.Add((codePoint, upper));

}

// Runs of characters at a stride of 1 or 2 whose upper case lies at the same distance.
var runs = new List<(int Start, int Count, int Stride, int Delta)>();

for (var index = 0; index < entries.Count;) {

    var (start, to) = entries[index];
    var delta       = to - start;
    var best        = (Count: 1, Stride: 1);

    foreach (var stride in new[] { 1, 2 }) {
        var count = 1;
        while (index + count < entries.Count && entries[index + count].From == start + count * stride && entries[index + count].To - entries[index + count].From == delta)
            count++;
        if (count > best.Count)
            best = (count, stride);
    }

    runs.Add((start, best.Count, best.Stride, delta));
    index += best.Count;

}

var text = new StringBuilder();

text.Append("""
/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP POI TS <https://github.com/OpenChargingCloud/WWCP_POI.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Written by scripts/ordinal-casing.cs, do not change it by hand.

""");

text.Append($"""
/**
 * The simple upper case of every character beyond ASCII as `StringComparison.OrdinalIgnoreCase` of .NET {Environment.Version}
 * compares it: runs of [first code point, count, stride, distance to the upper case]. No character beyond ASCII is
 * compared as one of ASCII, so ı is not I and ſ is not S; ᾳ is ᾼ, as its simple upper case is.
 */
const RUNS: readonly (readonly [ number, number, number, number ])[] = [

""");

foreach (var (start, count, stride, delta) in runs)
    text.Append($"    [ 0x{start:X4}, {count}, {stride}, {delta} ],\n");

text.Append("""
];

const UPPER = new Map<number, number>();

for (const [ start, count, stride, delta ] of RUNS)
    for (let index = 0; index < count; index++)
        UPPER.set(start + index * stride, start + index * stride + delta);

/** A character beyond ASCII, a whole code point, as `StringComparison.OrdinalIgnoreCase` compares it. */
export const ordinalUpper = (character: string): string => {
    const upper = UPPER.get(character.codePointAt(0) ?? 0);
    return upper === undefined ? character : String.fromCodePoint(upper);
};

""");

var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath("scripts/ordinal-casing.cs"))!, "..", "src", "network", "ordinalCasing.ts");
File.WriteAllText(path, text.ToString().Replace("\r\n", "\n"));
Console.WriteLine($"{entries.Count} characters in {runs.Count} runs, .NET {Environment.Version}: {Path.GetFullPath(path)}");
