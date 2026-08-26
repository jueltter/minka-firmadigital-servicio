/*
 * Firma Digital: Servicio
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package ec.gob.firmadigital.servicio.pdf;

import static ec.gob.firmadigital.libreria.utils.CheckPDF.checkPDF;
import ec.gob.firmadigital.servicio.CertificadoRevocadoException;
import ec.gob.firmadigital.servicio.crl.ServicioConsultaCrl;
import ec.gob.firmadigital.servicio.exception.Base64InvalidoException;
import ec.gob.firmadigital.servicio.util.Base64Util;
import ec.gob.firmadigital.libreria.certificate.CertEcUtils;
import ec.gob.firmadigital.libreria.exceptions.OcspValidationException;
import ec.gob.firmadigital.libreria.exceptions.InvalidFormatException;
import ec.gob.firmadigital.libreria.sign.SignInfo;
import ec.gob.firmadigital.libreria.sign.Signer;
import ec.gob.firmadigital.libreria.certificate.to.DatosUsuario;
import ec.gob.firmadigital.libreria.exceptions.EntidadCertificadoraNoValidaException;
import ec.gob.firmadigital.libreria.sign.pdf.BasePdfSigner;
import ec.gob.firmadigital.libreria.utils.Utils;
import java.io.IOException;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfReader;
import java.security.KeyStoreException;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.List;
import java.util.logging.Logger;
import jakarta.ejb.EJB;
import jakarta.ejb.Stateless;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.Response.Status;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.logging.Level;

/**
 * Servicio de verificacion de archivos PDF.
 *
 * @author Ricardo Arguello
 */
@Stateless
@Path("/validacionpdf")
public class ServicioValidacionPdf {

    @EJB
    private ServicioConsultaCrl servicioCrl;

    private static final Logger LOGGER = Logger.getLogger(ServicioValidacionPdf.class.getName());

    public String getNombre(byte[] pdf) throws IOException, InvalidFormatException, CertificadoRevocadoException {
        Signer signer = new BasePdfSigner();
        List<SignInfo> singInfos = signer.getSigners(pdf);
        if (!singInfos.isEmpty()) {
            SignInfo firma = singInfos.get(0);
            X509Certificate certificado = firma.getCerts()[0];
            LOGGER.info("Verificando CRL local del certificado");
            boolean revocado = servicioCrl.isRevocado(certificado.getSerialNumber());
            LOGGER.log(Level.INFO, "revocado={0}", revocado);
            if (revocado) {
                throw new CertificadoRevocadoException();
            }
            return Utils.getCN(certificado);
        } else {
            return "Unknown";
        }
    }

    @POST
    @Consumes(MediaType.TEXT_PLAIN)
    @Produces(MediaType.APPLICATION_JSON)
    public Response verificarPdf(String archivoBase64)
            throws KeyStoreException, SignatureException, OcspValidationException {
        try {
            byte[] byteDocumento = Base64Util.decode(archivoBase64);
            Signer signer = new BasePdfSigner();
            List<SignInfo> firmas;
            try (InputStream inputStreamDocumento = new ByteArrayInputStream(byteDocumento); PdfReader pdfReader = new PdfReader(inputStreamDocumento); PdfDocument pdfDocument = new PdfDocument(pdfReader)) {
                String mensajeAnalisisDocumento = checkPDF(pdfDocument);
                if (mensajeAnalisisDocumento != null) {
                    LOGGER.log(Level.WARNING, "XploitException: {0}", mensajeAnalisisDocumento);
                    return Response.status(Status.BAD_REQUEST).entity(mensajeAnalisisDocumento)
                            .build();
                } else {
                    firmas = signer.getSigners(byteDocumento);
                    // Para construir un array de firmantes
                    JsonArrayBuilder arrayBuilder = Json.createArrayBuilder();
                    JsonObjectBuilder objectBuilder = Json.createObjectBuilder();
                    try {
                        SimpleDateFormat sdf = new SimpleDateFormat("dd-MM-yyyy HH:mm:ss");
                        for (SignInfo firma : firmas) {
                            //arreglar certificados invalidos
                            JsonObjectBuilder builder = Json.createObjectBuilder();
                            X509Certificate certificado = firma.getCerts()[0];
                            DatosUsuario datosUsuario = CertEcUtils.getDatosUsuarios(certificado);
                            builder.add("fecha", sdf.format(firma.getSigningTime()));
                            builder.add("cedula", datosUsuario.getCedula());
                            builder.add("nombre", datosUsuario.getNombre() + " " + datosUsuario.getApellido());
                            builder.add("email", datosUsuario.getEmail());
                            builder.add("cargo", datosUsuario.getCargo());
                            builder.add("institucion", datosUsuario.getInstitucion());
                            arrayBuilder.add(builder);
                        }
                    } catch (EntidadCertificadoraNoValidaException ex) {
                        Logger.getLogger(ServicioValidacionPdf.class.getName()).log(Level.SEVERE, null, ex);
                        objectBuilder.add("error", "Entidad Certificadora no reconocida");
                    }
                    // Construir JSON
                    JsonArray jsonArray = arrayBuilder.build();
                    String json = objectBuilder.add("firmantes", jsonArray).build().toString();
                    return Response.ok(json, MediaType.APPLICATION_JSON).build();
                }
            }
        } catch (Base64InvalidoException e) {
            return Response.status(Status.BAD_REQUEST).entity("Error al decodificar Base64").build();
        } catch (InvalidFormatException | IOException e) {
            return Response.status(Status.BAD_REQUEST).entity("Error al verificar PDF: \"" + e.getMessage() + "\"")
                    .build();
        }
    }
}
