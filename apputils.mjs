
class appUtils {
    constructor() {
    }
    randomString(length) { // Function to generate random string with specified length
        var result = '';
        var characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
        var charactersLength = characters.length;
        for (var i = 0; i < length; i++) {
            result += characters.charAt(Math.floor(Math.random() * charactersLength));
        }
        return result;
    }

    findinArray(arr, strng) { // Function to find string in array and return array index or -1
        for (var aidx = 0; aidx < arr.length; aidx++) {
            if (arr[aidx] == strng) {
                return aidx;
            }
        }
        return -1;
    }

    ip2int(ip) { // Convert dotted IP address to decimal number
        var d = String(ip).split('.');
        return (((((+d[0]) * 256) + (+d[1])) * 256) + (+d[2])) * 256 + (+d[3]);
    }

    int2ip(num) { // Convert decimal number representation to IP dotted address
        var ip = num % 256;
        for (var i = 3; i > 0; i--) {
            num = Math.floor(num / 256);
            ip = num % 256 + '.' + ip;
        }
        return ip;
    }

    validateIPsubnet(ip) { //Validate IP address with netmask
        const ipRegex = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\/(0?[8-9]|[1-2][0-9]|3[0-2]))$/;
        return ipRegex.test(ip);
    }

    validateIPaddress(ip) { //Validate IP address without netmask
        if (typeof ip !== 'string') return false;
        const ipRegex = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
        return ipRegex.test(ip);
    }

    validateIP(ip) { //Validate IP address with/without netmask
        if (typeof ip !== 'string') return false;
        const ipRegex = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\/(0?[8-9]|[1-2][0-9]|3[0-2])){0,1}$/;
        return ipRegex.test(ip);
    }

    validateMac(mac) { //Validate MAC address with colon in between octets
        if (typeof mac !== 'string') return false;
        const macRegex = /^([0-9A-Fa-f]{2}[:]){5}([0-9A-Fa-f]{2})$/;
        return macRegex.test(mac);
    }

    // Parse the nmap-services file into a frequency sorted port table.
    // Used to build the nmap -p argument instead of --top-ports, which some
    // nmap builds (alpine linux) reject outright.
    parseServicesTable(text) {
        const table = [];
        if (typeof text !== 'string') return table;
        for (const line of text.split('\n')) {
            if (!line || line.startsWith('#')) continue;
            const fields = line.trim().split(/\s+/);
            if (fields.length < 3) continue;
            const [portstr, proto] = fields[1].split('/');
            const freq = parseFloat(fields[2]);
            const port = parseInt(portstr, 10);
            if (proto !== 'tcp' && proto !== 'udp') continue;
            if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
            if (!Number.isFinite(freq)) continue;
            table.push({ port: port, freq: freq, proto: proto });
        }
        table.sort((a, b) => b.freq - a.freq);
        return table;
    }

    // Build the nmap -p argument for the requested number of tcp/udp ports.
    // Returns null when nothing has to be passed (0 ports on both protocols).
    buildPortArgument(table, tcpports, udpports) {
        const pick = (proto, count) => {
            count = parseInt(count, 10);
            if (!Number.isFinite(count) || count <= 0) return [];
            if (count >= 65535) return null; // every port
            return table.filter(p => p.proto === proto).slice(0, count).map(p => p.port);
        };
        const tcp = pick('tcp', tcpports);
        const udp = pick('udp', udpports);
        if (tcp === null) return '-p-';
        const parts = [];
        if (tcp.length > 0) parts.push('T:' + tcp.join(','));
        if (udp.length > 0) parts.push('U:' + udp.join(','));
        if (parts.length === 0) return null;
        return '-p ' + parts.join(',');
    }

    // Minimal RFC4180 CSV parser (quoted fields, doubled quotes, CRLF/LF).
    parseCSV(text) {
        const rows = [];
        let row = [];
        let field = '';
        let quoted = false;
        const src = String(text || '').replace(/^\uFEFF/, '');
        for (let i = 0; i < src.length; i++) {
            const ch = src[i];
            if (quoted) {
                if (ch === '"') {
                    if (src[i + 1] === '"') { field += '"'; i++; }
                    else quoted = false;
                } else field += ch;
            } else if (ch === '"') {
                quoted = true;
            } else if (ch === ',') {
                row.push(field); field = '';
            } else if (ch === '\n') {
                row.push(field); field = '';
                if (row.length > 1 || row[0] !== '') rows.push(row);
                row = [];
            } else if (ch === '\r') {
                // ignore, handled by \n
            } else field += ch;
        }
        if (field !== '' || row.length > 0) { row.push(field); if (row.length > 1 || row[0] !== '') rows.push(row); }
        return rows;
    }

    combineConsecutiveNumbers(numbers) { // Combines array of numbers into consecutive ranges sorted ascending
        numbers.sort((a, b) => a - b); // Sort the numbers in ascending order
        let ranges = [];
        let start = numbers[0];
        let end = numbers[0];

        for (let i = 1; i < numbers.length; i++) {
            if (numbers[i] === end + 1) {
                end = numbers[i]; // Extend the current range
            } else {
                ranges.push({ start, end }); // Add the completed range to the list
                start = numbers[i]; // Start a new range
                end = numbers[i];
            }
        }

        ranges.push({ start, end }); // Add the last completed range to the list

        // Output the numbers within the ranges, separated by commas
        let output = '';
        for (let range of ranges) {
            if (range.start === range.end) {
                output += `${range.start},`;
            } else {
                output += `${range.start}-${range.end},`;
            }
        }

        // Remove the trailing comma
        output = output.slice(0, -1);

        return output; //text string containing all numbers combined in ranges
    }
}

export default appUtils;
