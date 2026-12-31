#region License Information (GPL v3)

/*
    ShareX - A program that allows you to take screenshots and share any file type
    Copyright (c) 2007-2025 ShareX Team

    This program is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

    Optionally you can also view the license at <http://www.gnu.org/licenses/>.
*/

#endregion License Information (GPL v3)

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using Newtonsoft.Json.Linq;
using ProtoBuf;
using ShareX.UploadersLib.Proto;

namespace ShareX.UploadersLib
{
    public abstract class GenericUploader : Uploader
    {
        public abstract UploadResult Upload(Stream stream, string fileName);

        protected UploadResult UploadAlone(CustomUploaderItem uploader, Stream stream, string fileName)
        {
            var nonce = RandomNumberGenerator.GetBytes(8);
            var key = RandomNumberGenerator.GetBytes(32);
            using var aes = new AesGcm(key, 16);

            FileChunk ReadChunk(int order)
            {
                stream.Position = (long)order * UploadersConfig.FileChunkSize;
                var data = new byte[Math.Min(UploadersConfig.FileChunkSize, stream.Length - stream.Position)];
                stream.ReadExactly(data);

                if (uploader.Encrypt)
                {
                    byte[] iv = [.. nonce, .. BitConverter.GetBytes(IPAddress.HostToNetworkOrder(order))];
                    var encrypted = new byte[data.Length + 16];
                    aes.Encrypt(iv, data, encrypted.AsSpan(0, data.Length), encrypted.AsSpan(data.Length));
                    data = encrypted;
                }

                return new FileChunk { Order = (uint)order, Data = data, Checksum = SHA512.HashData(data) };
            }

            var totalChunks = (int)Math.Ceiling((double)stream.Length / UploadersConfig.FileChunkSize);
            var checksum = SHA512.HashData(Enumerable.Range(0, totalChunks).SelectMany(order => ReadChunk(order).Checksum).ToArray());

            var input = new CustomUploaderInput(fileName, "", uploader.Encrypt ? $"c:{Convert.ToHexStringLower(nonce)}:{Convert.ToHexStringLower(key)}" : "");
            var query = $"?encrypted={(uploader.Encrypt ? "1" : "")}&deleteAfterView={(uploader.DeleteAfterView ? "1" : "")}";
            var payload = $"{{\"totalChunks\":{totalChunks},\"checksum\":\"{Convert.ToBase64String(checksum)}\",\"fileSize\":{stream.Length}}}";

            var result = new UploadResult { Response = SendRequest(uploader.RequestMethod, uploader.GetRequestURL(input) + query, payload, headers: uploader.GetHeaders(input)) };
            uploader.TryParseResponse(result, LastResponseInfo, Errors, input);
            if (LastResponseInfo?.IsSuccess != true)
                return result;

            var response = JObject.Parse(result.Response);
            var uploaded = response["existingChunks"]?.ToObject<HashSet<int>>() ?? [];

            for (var order = 0; order < totalChunks; order++)
            {
                // The last one is what finishes the upload
                if (uploaded.Contains(order) && order < totalChunks - 1)
                    continue;

                for (var attempt = 1; ; attempt++)
                {
                    using var body = new MemoryStream();
                    Serializer.Serialize(body, ReadChunk(order));
                    var sent = SendRequest(uploader.RequestMethod, $"https://api.alo.ne/file/chunk/{response["fileId"]}", body, headers: uploader.GetHeaders(input)) != null;
                    if (StopUploadRequested || (!sent && attempt == 3))
                        return new UploadResult();
                    if (sent)
                        break;

                    Errors.Errors.Clear();
                    Thread.Sleep(1000);
                }
            }

            return result;
        }
    }
}